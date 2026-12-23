package anchor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"golang.org/x/mod/sumdb/note"
	_ "modernc.org/sqlite"

	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

const (
	witnessProofLimit = 63
	witnessSizeMedia  = "text/x.tlog.size"
	maxWitnessRequest = maxWitnessNote + witnessProofLimit*45 + 32
)

// Witness is a C2SP tlog-witness service backed by its own SQLite file.
type Witness struct {
	db       *sql.DB
	signer   *WitnessSigner
	clock    func() time.Time
	logs     map[string]note.Verifiers
	originBy map[string]string // Lowercase SHA-256 of an origin to the configured origin.
}

// OpenWitness pins Ed25519 log note keys and opens a durable state file. It
// creates a missing file, but refuses an existing one without a pinned identity.
// scopex-witness refuses a missing file before it calls this.
// The same witness identity must retain this state across restarts.
func OpenWitness(ctx context.Context, path string, signer *WitnessSigner, logKeys []string, clock func() time.Time) (*Witness, error) {
	return openWitness(ctx, path, signer, logKeys, clock, false)
}

// InitWitness is OpenWitness for the first start of a new identity. It refuses a
// state file that already holds one.
func InitWitness(ctx context.Context, path string, signer *WitnessSigner, logKeys []string, clock func() time.Time) (*Witness, error) {
	return openWitness(ctx, path, signer, logKeys, clock, true)
}

func openWitness(ctx context.Context, path string, signer *WitnessSigner, logKeys []string, clock func() time.Time, initialise bool) (*Witness, error) {
	if signer == nil || clock == nil || len(logKeys) == 0 || len(logKeys) > 1024 {
		return nil, errors.New("witness requires a key, clock and configured log keys")
	}
	byOrigin := make(map[string][]note.Verifier)
	seenKeys := make(map[keyIdentity]bool)
	for _, raw := range logKeys {
		if len(raw) > 512 {
			return nil, errors.New("invalid log key")
		}
		key, err := note.NewVerifier(raw)
		if err != nil || !validName(key.Name()) {
			return nil, errors.New("invalid log key")
		}
		parts := strings.SplitN(raw, "+", 3)
		data, ok := decodeBase64(parts[2])
		if !ok || len(data) != 33 || data[0] != 1 || !sig.ValidEd25519PublicKey(data[1:]) {
			return nil, errors.New("invalid Ed25519 log key")
		}
		id := keyIdentity{key.Name(), key.KeyHash()}
		if seenKeys[id] {
			return nil, errors.New("duplicate log key")
		}
		seenKeys[id] = true
		byOrigin[key.Name()] = append(byOrigin[key.Name()], key)
	}
	if path == "" || path == ":memory:" {
		return nil, errors.New("witness state file is required")
	}
	db, err := openWitnessDB(ctx, path, signer.VerifierKey(), initialise)
	if err != nil {
		return nil, err
	}
	w := &Witness{db, signer, clock, make(map[string]note.Verifiers), make(map[string]string)}
	for origin, keys := range byOrigin {
		w.logs[origin] = note.VerifierList(keys...)
		digest := sha256.Sum256([]byte(origin))
		w.originBy[hex.EncodeToString(digest[:])] = origin
	}
	return w, nil
}

func openWitnessDB(ctx context.Context, path, verifier string, initialise bool) (*sql.DB, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, errors.New("invalid witness state path")
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err == nil {
		initialise = true
		if err := file.Close(); err != nil {
			return nil, errors.New("could not create witness state")
		}
	} else if !errors.Is(err, os.ErrExist) {
		return nil, errors.New("could not open witness state")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || (runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0) {
		return nil, errors.New("witness state must be a private regular file")
	}

	uriPath := filepath.ToSlash(path)
	if !strings.HasPrefix(uriPath, "/") {
		uriPath = "/" + uriPath
	}
	u := url.URL{Scheme: "file", Path: uriPath}
	u.RawQuery = url.Values{
		"mode": {"rw"}, // Never create a database here.
		// EXTRA also syncs the directory after the journal is removed, so that a
		// power cut cannot undo a commit whose cosignature was already sent.
		"_pragma": {"busy_timeout(5000)", "synchronous(EXTRA)", "trusted_schema(OFF)"},
		"_txlock": {"immediate"},
	}.Encode()
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, errors.New("could not open witness state database")
	}
	db.SetMaxOpenConns(8)
	if err := checkWitnessDB(ctx, db, verifier, initialise); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// checkWitnessDB pins the verifier key in a new state, or compares it with the
// one that an existing state holds.
func checkWitnessDB(ctx context.Context, db *sql.DB, verifier string, initialise bool) error {
	bad := errors.New("could not initialise witness state")
	if !initialise {
		var pinned string
		if err := db.QueryRowContext(ctx, "SELECT verifier FROM witness_identity WHERE id=1 AND length(verifier)<=2048").Scan(&pinned); err != nil {
			return errors.New("could not read a pinned identity from the witness state")
		}
		if pinned != verifier {
			return errors.New("witness key does not match stored identity")
		}
		return nil
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return bad
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS witness_identity (
			id INTEGER PRIMARY KEY CHECK (id = 1), verifier TEXT NOT NULL
		) STRICT;
		CREATE TABLE IF NOT EXISTS witness_checkpoints (
			origin TEXT PRIMARY KEY, signed BLOB NOT NULL, cosignature TEXT NOT NULL
		) STRICT;`)
	if err != nil {
		return bad
	}
	result, err := tx.ExecContext(ctx, "INSERT INTO witness_identity (id, verifier) VALUES (1, ?) ON CONFLICT (id) DO NOTHING", verifier)
	if err != nil {
		return bad
	}
	if added, err := result.RowsAffected(); err != nil {
		return bad
	} else if added == 0 {
		return errors.New("witness state already holds an identity")
	}
	if err := tx.Commit(); err != nil {
		return bad
	}
	return nil
}

func (w *Witness) Close() error { return w.db.Close() }

// Handler serves add-checkpoint and the witness checkpoint retrieval endpoint.
func (w *Witness) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /add-checkpoint", w.addCheckpoint)
	mux.HandleFunc("GET /{originHash}/checkpoint", w.getCheckpoint)
	return mux
}

func (w *Witness) addCheckpoint(rw http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(http.MaxBytesReader(rw, r.Body, maxWitnessRequest))
	if err != nil {
		http.Error(rw, "invalid request size", http.StatusBadRequest)
		return
	}
	cp, proof, err := parseWitnessRequest(raw)
	if err != nil {
		http.Error(rw, err.Error(), http.StatusBadRequest)
		return
	}
	keys, ok := w.logs[cp.Origin]
	if !ok {
		http.Error(rw, "unknown log origin", http.StatusNotFound)
		return
	}
	verified, err := note.Open(cp.signed, keys)
	if err != nil {
		http.Error(rw, "invalid log signature", http.StatusForbidden)
		return
	}
	// Keep only trusted log signatures in the retrieved note. The submitted note
	// may contain unrelated or forged witness lines.
	noteBytes := append(bytes.Clone(cp.body), '\n')
	for _, sig := range verified.Sigs {
		noteBytes = fmt.Appendf(noteBytes, "— %s %s\n", sig.Name, sig.Base64)
	}

	currentSize, cosignature, status := w.advance(r.Context(), cp, proof, noteBytes)
	switch status {
	case http.StatusOK:
		rw.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(rw, cosignature)
	case http.StatusConflict:
		rw.Header().Set("Content-Type", witnessSizeMedia)
		rw.WriteHeader(status)
		_, _ = fmt.Fprintf(rw, "%d\n", currentSize)
	case http.StatusUnprocessableEntity:
		http.Error(rw, "checkpoint is inconsistent", status)
	default:
		http.Error(rw, "could not persist witness checkpoint", status)
	}
}

func parseWitnessRequest(raw []byte) (checkpoint, tlog.ConsistencyProof, error) {
	bad := errors.New("invalid checkpoint submission")
	prefix, signed, ok := bytes.Cut(raw, []byte("\n\n"))
	if !ok {
		return checkpoint{}, tlog.ConsistencyProof{}, bad
	}
	lines := strings.Split(string(prefix), "\n")
	size, old := strings.CutPrefix(lines[0], "old ")
	from, err := parseSize(size)
	if !old || err != nil || len(lines)-1 > witnessProofLimit {
		return checkpoint{}, tlog.ConsistencyProof{}, bad
	}
	cp, err := parseCheckpoint(signed)
	if err != nil || from > cp.Size {
		return checkpoint{}, tlog.ConsistencyProof{}, bad
	}
	proof := tlog.ConsistencyProof{From: from, To: cp.Size}
	for _, line := range lines[1:] {
		hash, ok := decodeBase64(line)
		if !ok || len(hash) != sha256.Size {
			return checkpoint{}, tlog.ConsistencyProof{}, bad
		}
		proof.Hashes = append(proof.Hashes, tlog.Hash(hash))
	}
	return cp, proof, nil
}

type witnessReader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (w *Witness) load(ctx context.Context, db witnessReader, origin string) (checkpoint, []byte, string, error) {
	var signed []byte
	var cosignature string
	err := db.QueryRowContext(ctx, `SELECT CASE WHEN length(signed)<=? THEN signed END,
		CASE WHEN length(cosignature)<=? THEN cosignature END FROM witness_checkpoints WHERE origin=?`,
		maxWitnessNote, maxWitnessNote, origin).Scan(&signed, &cosignature)
	if err != nil {
		return checkpoint{}, nil, "", err
	}
	cp, cpErr := parseCheckpoint(signed)
	lines, sigErr := parseSignatureLines([]byte(cosignature))
	if cpErr != nil || cp.Origin != origin || sigErr != nil || len(lines) != 1 || !verifyLine(w.signer.key, cp, lines[0]) {
		return checkpoint{}, nil, "", errors.New("invalid stored witness checkpoint")
	}
	return cp, signed, cosignature, nil
}

func (w *Witness) advance(ctx context.Context, cp checkpoint, proof tlog.ConsistencyProof, signed []byte) (int64, string, int) {
	fail := http.StatusInternalServerError
	// BEGIN IMMEDIATE serialises this read/verify/write across processes sharing
	// the SQLite file. No signature is returned before the commit succeeds.
	tx, err := w.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, "", fail
	}
	defer tx.Rollback()
	old, _, _, err := w.load(ctx, tx, cp.Origin)
	if errors.Is(err, sql.ErrNoRows) {
		old.Head = tlog.Head{Origin: cp.Origin, Root: sha256.Sum256(nil)}
	} else if err != nil {
		return 0, "", fail
	}
	if old.Size != proof.From {
		return old.Size, "", http.StatusConflict
	}
	if tlog.VerifyConsistency(old.Head, cp.Head, proof) != nil {
		return old.Size, "", http.StatusUnprocessableEntity
	}
	cosignature, err := w.signer.sign(cp, w.clock())
	if err != nil {
		return 0, "", fail
	}
	if len(signed)+len(cosignature) > maxWitnessNote {
		return 0, "", fail
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO witness_checkpoints (origin, signed, cosignature)
		VALUES (?, ?, ?) ON CONFLICT (origin) DO UPDATE SET signed=excluded.signed, cosignature=excluded.cosignature`,
		cp.Origin, signed, cosignature)
	if err != nil || tx.Commit() != nil {
		return 0, "", fail
	}
	return cp.Size, cosignature, http.StatusOK
}

func (w *Witness) getCheckpoint(rw http.ResponseWriter, r *http.Request) {
	origin, ok := w.originBy[r.PathValue("originHash")]
	if !ok {
		http.NotFound(rw, r)
		return
	}
	_, signed, cosignature, err := w.load(r.Context(), w.db, origin)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(rw, r)
		return
	}
	if err != nil {
		http.Error(rw, "could not read witness checkpoint", http.StatusInternalServerError)
		return
	}
	rw.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = rw.Write(append(signed, cosignature...))
}
