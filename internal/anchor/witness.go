package anchor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/bits"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"golang.org/x/mod/sumdb/note"
	merkle "golang.org/x/mod/sumdb/tlog"
	_ "modernc.org/sqlite"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/cosign"
	"github.com/magrathean-uk/scopex/internal/sig"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

const (
	witnessProofLimit = 63
	witnessSizeMedia  = "text/x.tlog.size"
	maxWitnessRequest = cosign.MaxNote + witnessProofLimit*45 + 32

	// A cosignature younger than this is given out again instead of a new one.
	// Checkpoints are public, so anyone can submit them again.
	cosignatureReuse = time.Minute

	// These mark a SQLite file as witness state, so that another program's
	// database is refused and an older witness does not use a newer layout.
	witnessApplicationID = 0x53435077 // "SCPw"
	witnessStateVersion  = 1
)

// Witness is a C2SP tlog-witness service backed by its own SQLite file.
type Witness struct {
	// Logger receives each refused inconsistent checkpoint and each storage
	// failure. Set it before use. It discards everything by default.
	Logger *slog.Logger

	db       *sql.DB
	signer   *cosign.Signer
	clock    func() time.Time
	logs     map[string]note.Verifiers
	originBy map[string]string // Lowercase SHA-256 of an origin to the configured origin.
}

// OpenWitness pins Ed25519 log note keys and opens a durable state file. It
// creates a missing file, but refuses an existing one without a pinned identity.
// scopex-witness refuses a missing file before it calls this.
// The same witness identity must retain this state across restarts.
func OpenWitness(ctx context.Context, path string, signer *cosign.Signer, logKeys []string, clock func() time.Time) (*Witness, error) {
	return openWitness(ctx, path, signer, logKeys, clock, false)
}

// InitWitness is OpenWitness for the first start of a new identity. It refuses a
// state file that already holds one.
func InitWitness(ctx context.Context, path string, signer *cosign.Signer, logKeys []string, clock func() time.Time) (*Witness, error) {
	return openWitness(ctx, path, signer, logKeys, clock, true)
}

func openWitness(ctx context.Context, path string, signer *cosign.Signer, logKeys []string, clock func() time.Time, initialise bool) (*Witness, error) {
	if signer == nil || clock == nil || len(logKeys) == 0 || len(logKeys) > 1024 {
		return nil, errors.New("witness requires a key, clock and configured log keys")
	}
	byOrigin := make(map[string][]note.Verifier)
	seenKeys := make(map[cosign.KeyIdentity]bool)
	for _, raw := range logKeys {
		key, err := ParseLogKey(raw)
		if err != nil {
			return nil, err
		}
		id := cosign.KeyIdentity{Name: key.Name(), ID: key.KeyHash()}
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
	w := &Witness{slog.New(slog.DiscardHandler), db, signer, clock, make(map[string]note.Verifiers), make(map[string]string)}
	for origin, keys := range byOrigin {
		w.logs[origin] = note.VerifierList(keys...)
		digest := sha256.Sum256([]byte(origin))
		w.originBy[hex.EncodeToString(digest[:])] = origin
	}
	return w, nil
}

// ParseLogKey reads the public signed-note key of a Scopex log.
func ParseLogKey(raw string) (note.Verifier, error) {
	bad := errors.New("invalid Ed25519 log public key")
	if len(raw) > 512 {
		return nil, bad
	}
	key, err := note.NewVerifier(raw)
	if err != nil || !cosign.ValidName(key.Name()) {
		return nil, bad
	}
	data, ok := cosign.DecodeBase64(strings.SplitN(raw, "+", 3)[2])
	if !ok || len(data) != 33 || data[0] != 1 || !sig.ValidEd25519PublicKey(data[1:]) {
		return nil, bad
	}
	return key, nil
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

const witnessTables = `
	CREATE TABLE witness_identity (
		id INTEGER PRIMARY KEY CHECK (id = 1), verifier TEXT NOT NULL
	) STRICT;
	CREATE TABLE witness_checkpoints (
		origin TEXT PRIMARY KEY, signed BLOB NOT NULL, cosignature TEXT NOT NULL
	) STRICT;`

// The first pair of notes per origin that the log signed for two histories. proof
// holds a JSON list of hashes: empty for two notes of one size, otherwise the
// consistency proof that ties the larger one to another tree of the accepted size.
const witnessForkTable = `
	CREATE TABLE witness_forks (
		origin TEXT PRIMARY KEY, accepted BLOB NOT NULL, conflicting BLOB NOT NULL, proof BLOB NOT NULL
	) STRICT;`

// checkWitnessDB pins the verifier key in a new state, or compares it with the
// one that an existing state holds. It changes nothing in a file that it refuses.
func checkWitnessDB(ctx context.Context, db *sql.DB, verifier string, initialise bool) error {
	failed := func(err error) error { return fmt.Errorf("could not open the witness state: %w", err) }
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return failed(err)
	}
	defer tx.Rollback()
	var application, version, objects, known int
	err = errors.Join(
		tx.QueryRowContext(ctx, "PRAGMA application_id").Scan(&application),
		tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version),
		tx.QueryRowContext(ctx, `SELECT count(*), count(CASE WHEN name IN ('witness_identity', 'witness_checkpoints') THEN 1 END)
			FROM sqlite_schema WHERE name NOT LIKE 'sqlite\_%' ESCAPE '\'`).Scan(&objects, &known),
	)
	if err != nil {
		return failed(err)
	}
	stamp := fmt.Sprintf("%s PRAGMA application_id=%d; PRAGMA user_version=%d;", witnessForkTable, witnessApplicationID, witnessStateVersion)
	unmarked := application == 0 && version == 0
	switch {
	case unmarked && objects == 0:
		if !initialise {
			return errors.New("the witness state holds no pinned identity")
		}
		if _, err := tx.ExecContext(ctx, witnessTables+stamp); err != nil {
			return failed(err)
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO witness_identity (id, verifier) VALUES (1, ?)", verifier); err != nil {
			return failed(err)
		}
		if err := tx.Commit(); err != nil {
			return failed(err)
		}
		return nil
	case unmarked && objects == 2 && known == 2:
		// The layout from before the marks. It is marked below.
	case application != witnessApplicationID:
		return errors.New("the witness state file belongs to another program; give the witness a file of its own")
	case version != witnessStateVersion:
		return fmt.Errorf("the witness state has format version %d, but this program supports only version %d", version, witnessStateVersion)
	}
	if initialise {
		return errors.New("witness state already holds an identity")
	}
	var pinned string
	if err := tx.QueryRowContext(ctx, "SELECT verifier FROM witness_identity WHERE id=1 AND length(verifier)<=2048").Scan(&pinned); err != nil {
		return errors.New("could not read a pinned identity from the witness state")
	}
	if pinned != verifier {
		return errors.New("witness key does not match stored identity")
	}
	if !unmarked {
		return nil
	}
	if _, err := tx.ExecContext(ctx, stamp); err != nil {
		return failed(err)
	}
	if err := tx.Commit(); err != nil {
		return failed(err)
	}
	return nil
}

func (w *Witness) Close() error { return w.db.Close() }

// Handler serves add-checkpoint and the two retrieval endpoints: the latest
// checkpoint of an origin and, if there is one, the evidence that its log forked.
func (w *Witness) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /add-checkpoint", w.addCheckpoint)
	mux.HandleFunc("GET /{originHash}/checkpoint", w.getCheckpoint)
	mux.HandleFunc("GET /{originHash}/fork", w.getFork)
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
	verified, err := note.Open(cp.Signed, keys)
	if err != nil {
		http.Error(rw, "invalid log signature", http.StatusForbidden)
		return
	}
	// Keep only trusted log signatures in the retrieved note. The submitted note
	// may contain unrelated or forged witness lines.
	noteBytes := append(bytes.Clone(cp.Body), '\n')
	for _, sig := range verified.Sigs {
		noteBytes = fmt.Appendf(noteBytes, "— %s %s\n", sig.Name, sig.Base64)
	}

	currentSize, cosignature, status, cause := w.advance(r.Context(), cp, proof, noteBytes)
	if cause != nil {
		// The checkpoint itself carries the log's signature. Where the witness
		// cannot prove a fork from it, this line is the only place that keeps it.
		w.Logger.Error("witness did not cosign a checkpoint", "origin", cp.Origin, "status", status,
			"witnessed_size", currentSize, "submitted_size", cp.Size, "error", cause.Error(), "submitted_checkpoint", string(noteBytes))
	}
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

func parseWitnessRequest(raw []byte) (cosign.Checkpoint, tlog.ConsistencyProof, error) {
	bad := errors.New("invalid checkpoint submission")
	prefix, signed, ok := bytes.Cut(raw, []byte("\n\n"))
	if !ok {
		return cosign.Checkpoint{}, tlog.ConsistencyProof{}, bad
	}
	lines := strings.Split(string(prefix), "\n")
	size, old := strings.CutPrefix(lines[0], "old ")
	from, err := cosign.ParseSize(size)
	if !old || err != nil || len(lines)-1 > witnessProofLimit {
		return cosign.Checkpoint{}, tlog.ConsistencyProof{}, bad
	}
	cp, err := cosign.ParseCheckpoint(signed)
	if err != nil || from > cp.Size {
		return cosign.Checkpoint{}, tlog.ConsistencyProof{}, bad
	}
	proof := tlog.ConsistencyProof{From: from, To: cp.Size}
	for _, line := range lines[1:] {
		hash, ok := cosign.DecodeBase64(line)
		if !ok || len(hash) != sha256.Size {
			return cosign.Checkpoint{}, tlog.ConsistencyProof{}, bad
		}
		proof.Hashes = append(proof.Hashes, tlog.Hash(hash))
	}
	return cp, proof, nil
}

type witnessReader interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// storedCheckpoint is the latest one that this witness cosigned for an origin.
type storedCheckpoint struct {
	cosign.Checkpoint
	line     cosign.SignatureLine
	cosigned time.Time
}

func (w *Witness) load(ctx context.Context, db witnessReader, origin string) (storedCheckpoint, error) {
	var signed []byte
	var cosignature string
	err := db.QueryRowContext(ctx, `SELECT CASE WHEN length(signed)<=? THEN signed END,
		CASE WHEN length(cosignature)<=? THEN cosignature END FROM witness_checkpoints WHERE origin=?`,
		cosign.MaxNote, cosign.MaxNote, origin).Scan(&signed, &cosignature)
	if err != nil {
		return storedCheckpoint{}, err
	}
	bad := errors.New("invalid stored witness checkpoint")
	cp, cpErr := cosign.ParseCheckpoint(signed)
	lines, sigErr := cosign.ParseSignatureLines([]byte(cosignature))
	if cpErr != nil || cp.Origin != origin || sigErr != nil || len(lines) != 1 {
		return storedCheckpoint{}, bad
	}
	at, ok := w.signer.Verify(cp, lines[0])
	if !ok {
		return storedCheckpoint{}, bad
	}
	return storedCheckpoint{cp, lines[0], at}, nil
}

// repeats reports whether a submission can be a repeated one: the submitter says that
// the witness already holds a tree of this size. The stored cosignature answers no other.
func repeats(cp cosign.Checkpoint, proof tlog.ConsistencyProof) bool {
	return proof.From == cp.Size && len(proof.Hashes) == 0
}

// reusable reports whether the stored cosignature answers a submission: it is
// recent, and it covers the submitted checkpoint too. ML-DSA covers the size and
// root only, Ed25519 the whole body.
func (w *Witness) reusable(old storedCheckpoint, cp cosign.Checkpoint, proof tlog.ConsistencyProof) bool {
	age := w.clock().Sub(old.cosigned)
	if !repeats(cp, proof) || cp.Size != old.Size || age < 0 || age >= cosignatureReuse {
		return false
	}
	_, ok := w.signer.Verify(cp, old.line)
	return ok
}

// advance returns the size that this witness holds, a cosignature if the status
// is 200, and the cause of a 422 or 500 or of a proven fork.
func (w *Witness) advance(ctx context.Context, cp cosign.Checkpoint, proof tlog.ConsistencyProof, signed []byte) (int64, string, int, error) {
	const fail = http.StatusInternalServerError
	// Answer a repeated submission without the write lock, so that a flood of
	// them does not keep the log's own submissions waiting.
	if repeats(cp, proof) {
		if old, err := w.load(ctx, w.db, cp.Origin); err == nil && w.reusable(old, cp, proof) {
			return old.Size, old.line.Wire, http.StatusOK, nil
		}
	}
	// BEGIN IMMEDIATE serialises this read/verify/write across processes sharing
	// the SQLite file. No signature is returned before the commit succeeds.
	tx, err := w.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, "", fail, err
	}
	defer tx.Rollback()
	old, err := w.load(ctx, tx, cp.Origin)
	if errors.Is(err, sql.ErrNoRows) {
		old.Head = emptyHead(cp.Origin)
	} else if err != nil {
		return 0, "", fail, err
	} else if cp.Size == old.Size && cp.Root != old.Root {
		status := http.StatusUnprocessableEntity
		if proof.From != old.Size {
			status = http.StatusConflict // The protocol's answer. The evidence is as good.
		}
		return old.Size, "", status, recordFork(ctx, tx, old.Checkpoint, signed, nil)
	}
	if old.Size != proof.From {
		return old.Size, "", http.StatusConflict, nil
	}
	if err := tlog.VerifyConsistency(old.Head, cp.Head, proof); err != nil {
		if extendsAnotherTree(cp.Head, proof) {
			return old.Size, "", http.StatusUnprocessableEntity, recordFork(ctx, tx, old.Checkpoint, signed, proof.Hashes)
		}
		return old.Size, "", http.StatusUnprocessableEntity, fmt.Errorf("the consistency proof does not link the submitted checkpoint to the witnessed one (the log has forked if it cannot give a valid one): %w", err)
	}
	if w.reusable(old, cp, proof) {
		return old.Size, old.line.Wire, http.StatusOK, nil // Another request was faster.
	}
	cosignature, err := w.signer.Sign(cp, w.clock())
	if err != nil {
		return old.Size, "", fail, err
	}
	if len(signed)+len(cosignature) > cosign.MaxNote {
		return old.Size, "", fail, errors.New("the cosigned checkpoint exceeds its size limit")
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO witness_checkpoints (origin, signed, cosignature)
		VALUES (?, ?, ?) ON CONFLICT (origin) DO UPDATE SET signed=excluded.signed, cosignature=excluded.cosignature`,
		cp.Origin, signed, cosignature)
	if err != nil {
		return old.Size, "", fail, err
	}
	if err := tx.Commit(); err != nil {
		return old.Size, "", fail, err
	}
	return cp.Size, cosignature, http.StatusOK, nil
}

// extendsAnotherTree reports whether a proof that does not fit the witnessed tree
// leads from some other tree of that size to the signed root. Nobody can make up
// such hashes, so the signed root then holds another history. If the witnessed
// size is a power of two, the proof leaves the old root out, because the reader is
// supposed to know it. Such a proof cannot be told from a wrong one.
func extendsAnotherTree(signed tlog.Head, proof tlog.ConsistencyProof) bool {
	// The proof runs from the bottom of the tree to the top. Going down from the
	// top, the sibling on the left belongs to the old tree and the one on the
	// right does not.
	var left []tlog.Hash
	hashes, low, high := proof.Hashes, int64(0), signed.Size
	for 0 < proof.From && proof.From < high {
		if len(hashes) == 0 {
			return false
		}
		sibling := hashes[len(hashes)-1]
		hashes = hashes[:len(hashes)-1]
		// The left subtree is the largest power of two below the width.
		middle := low + 1<<(bits.Len64(uint64(high-low-1))-1)
		if proof.From <= middle {
			high = middle
		} else {
			left = append(left, sibling)
			low = middle
		}
	}
	if low == 0 || len(hashes) != 1 {
		return false
	}
	root := hashes[0]
	for _, sibling := range slices.Backward(left) {
		root = merkle.NodeHash(sibling, root)
	}
	other := tlog.Head{Origin: signed.Origin, Size: proof.From, Root: root}
	return tlog.VerifyConsistency(other, signed, proof) == nil
}

// recordFork keeps the first contradiction per origin: two notes that the log
// signed for different histories. hashes is the proof that the later one needs if
// it is of a larger tree. It always returns an error.
func recordFork(ctx context.Context, tx *sql.Tx, accepted cosign.Checkpoint, conflicting []byte, hashes []tlog.Hash) error {
	fork := "FORKED LOG: the log signed two different trees of the same size"
	if len(hashes) != 0 {
		fork = "FORKED LOG: the log signed a larger tree that does not contain the witnessed one"
	}
	proof, err := canon.Marshal(slices.Concat([]tlog.Hash{}, hashes)) // Never null.
	if err == nil {
		_, err = tx.ExecContext(ctx, `INSERT INTO witness_forks (origin, accepted, conflicting, proof)
			VALUES (?, ?, ?, ?) ON CONFLICT (origin) DO NOTHING`, accepted.Origin, accepted.Signed, conflicting, proof)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		return fmt.Errorf("%s; the evidence could not be saved: %w", fork, err)
	}
	return fmt.Errorf("%s; both signed checkpoints are saved, see /%x/fork", fork, sha256.Sum256([]byte(accepted.Origin)))
}

func (w *Witness) getCheckpoint(rw http.ResponseWriter, r *http.Request) {
	origin, ok := w.originBy[r.PathValue("originHash")]
	if !ok {
		http.NotFound(rw, r)
		return
	}
	cp, err := w.load(r.Context(), w.db, origin)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(rw, r)
		return
	}
	if err != nil {
		w.Logger.Error("could not read a witnessed checkpoint", "origin", origin, "error", err.Error())
		http.Error(rw, "could not read witness checkpoint", http.StatusInternalServerError)
		return
	}
	rw.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = rw.Write(append(bytes.Clone(cp.Signed), cp.line.Wire...))
}

// getFork serves the two contradicting notes and, if the second is of a larger
// tree, the proof that it contains another tree of the first one's size. Both
// notes carry the log's signature, so anyone can check them without trusting this
// witness.
func (w *Witness) getFork(rw http.ResponseWriter, r *http.Request) {
	origin, ok := w.originBy[r.PathValue("originHash")]
	if !ok {
		http.NotFound(rw, r)
		return
	}
	var accepted, conflicting, proof []byte
	err := w.db.QueryRowContext(r.Context(), "SELECT accepted, conflicting, proof FROM witness_forks WHERE origin=?", origin).Scan(&accepted, &conflicting, &proof)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(rw, r)
		return
	}
	var data []byte
	if err == nil {
		data, err = canon.Marshal(map[string]any{"accepted": string(accepted), "conflicting": string(conflicting), "proof": json.RawMessage(proof)})
	}
	if err != nil {
		w.Logger.Error("could not read the evidence of a forked log", "origin", origin, "error", err.Error())
		http.Error(rw, "could not read the evidence of a forked log", http.StatusInternalServerError)
		return
	}
	rw.Header().Set("Content-Type", "application/json")
	_, _ = rw.Write(data)
}
