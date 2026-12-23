package anchor

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

const logOrigin = "example.test/scopex"

var testTime = time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)

func testStore(t *testing.T) *store.SQLite {
	t.Helper()
	s, err := store.OpenSQLite(t.Context(), filepath.Join(t.TempDir(), "log.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func testLogKeys(t *testing.T, origin string) (private, public string) {
	t.Helper()
	private, public, err := tlog.GenerateKey(origin)
	if err != nil {
		t.Fatal(err)
	}
	return private, public
}

func addTestOrg(t *testing.T, s store.Store, private, origin, org string) store.Checkpoint {
	t.Helper()
	var cp store.Checkpoint
	err := s.Update(t.Context(), func(w store.Writer) error {
		if org != "" {
			evidence := []byte("synthetic identity for " + org)
			_, err := w.RegisterOrg(tlog.Entry{
				Type: tlog.OrgRegister, OrgID: org, Domains: []string{org + ".example.test"},
				Method: tlog.DNS, Level: tlog.DomainControl, EvidenceDigest: canon.Sum(evidence),
			}, evidence)
			if err != nil {
				return err
			}
		}
		var err error
		cp.Head, cp.Signed, err = tlog.NewCheckpoint(w, origin, private, testTime)
		if err != nil {
			return err
		}
		return w.SaveCheckpoint(cp.Signed, cp.Extras)
	})
	if err != nil {
		t.Fatal(err)
	}
	return cp
}

func signerForTest(t *testing.T, name, algorithm string) *WitnessSigner {
	t.Helper()
	seed := sha256.Sum256([]byte("test witness " + name))
	signer, err := NewWitnessSigner(name, algorithm, seed[:])
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func openTestWitness(t *testing.T, path string, signer *WitnessSigner, logKeys ...string) *Witness {
	t.Helper()
	w, err := OpenWitness(t.Context(), path, signer, logKeys, func() time.Time { return testTime })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Close() })
	return w
}

func witnessPost(handler http.Handler, signed []byte, from int64, hashes ...tlog.Hash) *httptest.ResponseRecorder {
	prefix := fmt.Appendf(nil, "old %d\n", from)
	for _, hash := range hashes {
		prefix = fmt.Appendf(prefix, "%s\n", base64.StdEncoding.EncodeToString(hash[:]))
	}
	prefix = append(prefix, '\n')
	request := httptest.NewRequest(http.MethodPost, "/add-checkpoint", bytes.NewReader(append(prefix, signed...)))
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, request)
	return res
}

func checkStatus(t *testing.T, res *httptest.ResponseRecorder, want int) {
	t.Helper()
	if res.Code != want {
		t.Fatalf("got HTTP %d, expected %d: %s", res.Code, want, res.Body.String())
	}
}

func TestWitnessClientAndPersistedState(t *testing.T) {
	log := testStore(t)
	logPrivate, logPublic := testLogKeys(t, logOrigin)
	oldCP := addTestOrg(t, log, logPrivate, logOrigin, "alpha")
	newCP := addTestOrg(t, log, logPrivate, logOrigin, "beta")
	witnesses := []*WitnessSigner{
		signerForTest(t, "witness.example/one", "mldsa44"),
		signerForTest(t, "witness.example/two", "ed25519"),
	}
	var routes []WitnessEndpoint
	var keys []string
	for i, signer := range witnesses {
		path := filepath.Join(t.TempDir(), "witness.sqlite")
		w := openTestWitness(t, path, signer, logPublic)
		checkStatus(t, witnessPost(w.Handler(), oldCP.Signed, 0), http.StatusOK)
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		w = openTestWitness(t, path, signer, logPublic)
		server := httptest.NewServer(w.Handler())
		t.Cleanup(server.Close)
		routes = append(routes, WitnessEndpoint{server.URL, signer.VerifierKey()})
		keys = append(keys, signer.VerifierKey())
		checkStatus(t, witnessPost(w.Handler(), newCP.Signed, 1), http.StatusUnprocessableEntity)
		stale := witnessPost(w.Handler(), newCP.Signed, 0)
		checkStatus(t, stale, http.StatusConflict)
		if stale.Header().Get("Content-Type") != witnessSizeMedia || stale.Body.String() != "1\n" {
			t.Fatalf("bad old-size conflict from witness %d", i)
		}
	}

	client, err := NewWitnessClient(routes, 2, StoreConsistency(log))
	if err != nil {
		t.Fatal(err)
	}
	extras, err := AttachCosignatures(t.Context(), log, newCP, client)
	if err != nil || len(extras.Cosignatures) != 2 {
		t.Fatalf("cosignature quorum failed: %v", err)
	}
	policy := WitnessPolicy{2, keys}
	if err := policy.Verify(newCP.Signed, extras.Cosignatures); err != nil {
		t.Fatal(err)
	}
	repeated := [][]byte{extras.Cosignatures[0], extras.Cosignatures[0]}
	if policy.Verify(newCP.Signed, repeated) == nil {
		t.Fatal("duplicates counted towards the quorum")
	}
	if policy.Verify(oldCP.Signed, extras.Cosignatures) == nil {
		t.Fatal("accepted cosignatures for another checkpoint")
	}
	if (WitnessPolicy{2, []string{keys[0], keys[0]}}).Verify(newCP.Signed, extras.Cosignatures) == nil {
		t.Fatal("accepted repeated trusted witness in policy")
	}
	aliasSeed := sha256.Sum256([]byte("test witness " + witnesses[1].key.name))
	alias, err := NewWitnessSigner("witness.example/alias", "ed25519", aliasSeed[:])
	if err != nil {
		t.Fatal(err)
	}
	if (WitnessPolicy{2, []string{keys[1], alias.VerifierKey()}}).Verify(newCP.Signed, extras.Cosignatures) == nil {
		t.Fatal("accepted one public key under two witness names")
	}

	single, err := NewWitnessClient(routes[:1], 1, StoreConsistency(log))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AttachCosignatures(t.Context(), log, newCP, single); err != nil {
		t.Fatal(err)
	}
	// A failing witness is named even when the other one meets the quorum.
	broken := httptest.NewServer(http.NotFoundHandler())
	defer broken.Close()
	partial, err := NewWitnessClient([]WitnessEndpoint{routes[0], {broken.URL, keys[1]}}, 1, StoreConsistency(log))
	if err != nil {
		t.Fatal(err)
	}
	var failures []string
	partial.Report = func(err error) { failures = append(failures, err.Error()) }
	if _, err := partial.Augment(t.Context(), newCP.Signed); err != nil || len(failures) != 1 || !strings.HasPrefix(failures[0], "witness 2: ") {
		t.Fatalf("failing witness was not reported: %v %q", err, failures)
	}
	// Refreshing one witness retains evidence from the other.
	err = log.View(t.Context(), func(r store.Reader) error {
		saved, err := r.LatestCheckpoint()
		if err != nil {
			return err
		}
		return policy.Verify(saved.Signed, saved.Extras.Cosignatures)
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, route := range routes {
		target := fmt.Sprintf("%s/%x/checkpoint", route.URL, sha256.Sum256([]byte(logOrigin)))
		retrieved, status, _, err := httpRequest(t.Context(), http.MethodGet, target, nil, "text/plain", "", tlog.MaxCheckpointBytes)
		if err != nil || status != http.StatusOK || !bytes.HasPrefix(retrieved, newCP.Signed) {
			t.Fatalf("bad witness retrieval: %d %v", status, err)
		}
		if _, err := tlog.VerifyCheckpoint(retrieved, logOrigin, logPublic); err != nil {
			t.Fatal(err)
		}
		if err := (WitnessPolicy{1, []string{route.VerifierKey}}).Verify(retrieved, nil); err != nil {
			t.Fatal(err)
		}
	}
}

func TestWitnessStateIdentity(t *testing.T) {
	_, public := testLogKeys(t, logOrigin)
	signer := signerForTest(t, "witness.example/one", "ed25519")
	clock := func() time.Time { return testTime }
	path := filepath.Join(t.TempDir(), "witness.sqlite")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenWitness(t.Context(), path, signer, []string{public}, clock); err == nil {
		t.Fatal("opened a state file without a pinned identity")
	}
	w, err := InitWitness(t.Context(), path, signer, []string{public}, clock)
	if err != nil {
		t.Fatal(err)
	}
	var synchronous int
	if err := w.db.QueryRowContext(t.Context(), "PRAGMA synchronous").Scan(&synchronous); err != nil || synchronous != 3 {
		t.Fatalf("witness state does not use synchronous=EXTRA: %d %v", synchronous, err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := InitWitness(t.Context(), path, signer, []string{public}, clock); err == nil {
		t.Fatal("initialised a state file that already holds an identity")
	}
	other := signerForTest(t, "witness.example/two", "ed25519")
	if _, err := OpenWitness(t.Context(), path, other, []string{public}, clock); err == nil {
		t.Fatal("opened the state of another identity")
	}
	openTestWitness(t, path, signer, public)
}

func TestWitnessRefusesForkAndRollback(t *testing.T) {
	log, fork := testStore(t), testStore(t)
	private, public := testLogKeys(t, logOrigin)
	earlier := addTestOrg(t, log, private, logOrigin, "alpha")
	later := addTestOrg(t, log, private, logOrigin, "beta")
	forkFirst := addTestOrg(t, fork, private, logOrigin, "wrong")
	forkLater := addTestOrg(t, fork, private, logOrigin, "beta")
	w := openTestWitness(t, filepath.Join(t.TempDir(), "witness.sqlite"),
		signerForTest(t, "witness.example/one", "ed25519"), public)
	h := w.Handler()
	checkStatus(t, witnessPost(h, earlier.Signed, 0), http.StatusOK)
	checkStatus(t, witnessPost(h, forkFirst.Signed, 1), http.StatusUnprocessableEntity)
	wrong, err := StoreConsistency(fork)(t.Context(), 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	checkStatus(t, witnessPost(h, forkLater.Signed, 1, wrong.Hashes...), http.StatusUnprocessableEntity)
	checkStatus(t, witnessPost(h, earlier.Signed, 1, wrong.Hashes...), http.StatusUnprocessableEntity)
	good, err := StoreConsistency(log)(t.Context(), 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	checkStatus(t, witnessPost(h, later.Signed, 1, good.Hashes...), http.StatusOK)
	checkStatus(t, witnessPost(h, earlier.Signed, 2), http.StatusBadRequest)
	rollback := witnessPost(h, earlier.Signed, 0)
	checkStatus(t, rollback, http.StatusConflict)
	if rollback.Body.String() != "2\n" {
		t.Fatal("witness state changed after rejected rollback")
	}
	checkStatus(t, witnessPost(h, forkLater.Signed, 2), http.StatusUnprocessableEntity)
}

func TestWitnessConcurrentStateUpdates(t *testing.T) {
	log, fork := testStore(t), testStore(t)
	private, public := testLogKeys(t, logOrigin)
	first := addTestOrg(t, log, private, logOrigin, "alpha")
	addTestOrg(t, fork, private, logOrigin, "alpha")
	left := addTestOrg(t, log, private, logOrigin, "left")
	right := addTestOrg(t, fork, private, logOrigin, "right")
	path := filepath.Join(t.TempDir(), "witness.sqlite")
	signer := signerForTest(t, "witness.example/one", "ed25519")
	a := openTestWitness(t, path, signer, public)
	b := openTestWitness(t, path, signer, public)
	checkStatus(t, witnessPost(a.Handler(), first.Signed, 0), http.StatusOK)
	leftProof, err := StoreConsistency(log)(t.Context(), 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	rightProof, err := StoreConsistency(fork)(t.Context(), 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	res := make(chan int, 2)
	go func() {
		<-start
		res <- witnessPost(a.Handler(), left.Signed, 1, leftProof.Hashes...).Code
	}()
	go func() {
		<-start
		res <- witnessPost(b.Handler(), right.Signed, 1, rightProof.Hashes...).Code
	}()
	close(start)
	status := []int{<-res, <-res}
	slices.Sort(status)
	if !slices.Equal(status, []int{200, 409}) {
		t.Fatalf("competing updates were not serialised: %v", status)
	}
}

func TestWitnessProtocolValidation(t *testing.T) {
	log := testStore(t)
	private, public := testLogKeys(t, logOrigin)
	foreignPrivate, _ := testLogKeys(t, "other.example")
	unknownPrivate, _ := testLogKeys(t, logOrigin)
	head := addTestOrg(t, log, private, logOrigin, "alpha")
	w := openTestWitness(t, filepath.Join(t.TempDir(), "witness.sqlite"),
		signerForTest(t, "witness.example/one", "ed25519"), public)
	h := w.Handler()
	cp, err := parseCheckpoint(head.Signed)
	if err != nil {
		t.Fatal(err)
	}
	resign := func(body, key string) []byte {
		signer, err := note.NewSigner(key)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := note.Sign(&note.Note{Text: body}, signer)
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	body := string(cp.body)
	emptyRootWrong := strings.Replace(body, "\n1\n", "\n0\n", 1)
	checkStatus(t, witnessPost(h, resign(emptyRootWrong, private), 0), http.StatusUnprocessableEntity)
	checkStatus(t, witnessPost(h, resign(strings.Replace(body, logOrigin, "other.example", 1), foreignPrivate), 0), http.StatusNotFound)
	checkStatus(t, witnessPost(h, resign(body, unknownPrivate), 0), http.StatusForbidden)
	checkStatus(t, witnessPost(h, head.Signed, 0, tlog.Hash{1}), http.StatusUnprocessableEntity)

	bogus := bytes.Clone(head.Signed)
	// Change a timestamp digit in the signed body while keeping the known signature's ID.
	i := bytes.Index(bogus, []byte("10:00:00"))
	bogus[i] = '2'
	checkStatus(t, witnessPost(h, bogus, 0), http.StatusForbidden)
	for _, prefix := range []string{
		"old 00\n\n",
		"old +0\n\n",
		"old 0\n" + strings.Repeat(base64.StdEncoding.EncodeToString(make([]byte, 32))+"\n", 64) + "\n",
		"old 0\n" + strings.Repeat("A", 43) + "\n\n",
	} {
		req := httptest.NewRequest(http.MethodPost, "/add-checkpoint", io.MultiReader(strings.NewReader(prefix), bytes.NewReader(head.Signed)))
		res := httptest.NewRecorder()
		h.ServeHTTP(res, req)
		checkStatus(t, res, http.StatusBadRequest)
	}
	unrelated := resign(body, unknownPrivate)
	_, unrelatedSig, _ := bytes.Cut(unrelated, []byte("\n\n"))
	combined := append(bytes.Clone(head.Signed), unrelatedSig...)
	checkStatus(t, witnessPost(h, combined, 0), http.StatusOK)
}

func TestC2SPCosignatureEncoding(t *testing.T) {
	const name = "witness.example/vector"
	cp := checkpoint{Head: tlog.Head{Origin: logOrigin, Size: 42, Root: sha256.Sum256([]byte("root"))}}
	cp.body = fmt.Appendf(nil, "%s\n42\n%s\nscopex-timestamp 2026-12-05T10:00:00Z\n",
		logOrigin, base64.StdEncoding.EncodeToString(cp.Root[:]))
	for _, algorithm := range []string{"ed25519", "mldsa44"} {
		t.Run(algorithm, func(t *testing.T) {
			signer := signerForTest(t, name, algorithm)
			line, err := signer.sign(cp, testTime)
			if err != nil {
				t.Fatal(err)
			}
			_, encoded, _ := strings.Cut(strings.TrimPrefix(strings.TrimSuffix(line, "\n"), "— "), " ")
			wire, err := base64.StdEncoding.DecodeString(encoded)
			if err != nil || len(wire) <= 12 {
				t.Fatal("invalid C2SP signature line")
			}
			vkey := strings.SplitN(signer.VerifierKey(), "+", 3)
			public, err := base64.StdEncoding.DecodeString(vkey[2])
			if err != nil {
				t.Fatal(err)
			}
			id := sha256.Sum256(append([]byte(name+"\n"), public...))
			if !bytes.Equal(wire[:4], id[:4]) || vkey[1] != fmt.Sprintf("%x", id[:4]) {
				t.Fatal("invalid C2SP key identifier")
			}
			at := binary.BigEndian.Uint64(wire[4:12])
			if at != uint64(testTime.Unix()) {
				t.Fatal("timestamp is not an 8-byte epoch value")
			}
			switch algorithm {
			case "ed25519":
				input := fmt.Appendf(nil, "cosignature/v1\ntime %d\n%s", at, cp.body)
				if public[0] != 4 || !ed25519.Verify(public[1:], input, wire[12:]) {
					t.Fatal("invalid C2SP timestamped Ed25519 message")
				}
			case "mldsa44":
				var input bytes.Buffer
				input.WriteString("subtree/v1\n\x00")
				input.WriteByte(byte(len(name)))
				input.WriteString(name)
				_ = binary.Write(&input, binary.BigEndian, at)
				input.WriteByte(byte(len(logOrigin)))
				input.WriteString(logOrigin)
				_ = binary.Write(&input, binary.BigEndian, [2]uint64{0, 42})
				input.Write(cp.Root[:])
				pub, err := mldsa.NewPublicKey(mldsa.MLDSA44(), public[1:])
				if err != nil || public[0] != 6 || mldsa.Verify(pub, input.Bytes(), wire[12:], nil) != nil {
					t.Fatal("invalid C2SP ML-DSA-44 subtree message")
				}
			}
		})
	}
}
