package anchor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/cosign"
	"github.com/magrathean-uk/scopex/internal/store"
	"github.com/magrathean-uk/scopex/internal/tlog"
)

const logOrigin = "example.test/scopex"

var testTime = time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)

func testStore(t *testing.T) *store.SQLite {
	t.Helper()
	s, err := store.OpenSQLite(t.Context(), filepath.Join(t.TempDir(), "log.sqlite"), store.Create)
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

func signerForTest(t *testing.T, name, algorithm string) *cosign.Signer {
	t.Helper()
	seed := sha256.Sum256([]byte("test witness " + name))
	signer, err := cosign.NewSigner(name, algorithm, seed[:])
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func openTestWitness(t *testing.T, path string, signer *cosign.Signer, logKeys ...string) *Witness {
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
	witnesses := []*cosign.Signer{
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
	policy := cosign.Policy{Keys: keys, Require: 2}
	if _, err := policy.VerifyWitnesses(newCP.Signed, extras.Cosignatures); err != nil {
		t.Fatal(err)
	}
	repeated := [][]byte{extras.Cosignatures[0], extras.Cosignatures[0]}
	if _, err := policy.VerifyWitnesses(newCP.Signed, repeated); err == nil {
		t.Fatal("duplicates counted towards the quorum")
	}
	if _, err := policy.VerifyWitnesses(oldCP.Signed, extras.Cosignatures); err == nil {
		t.Fatal("accepted cosignatures for another checkpoint")
	}
	if _, err := (cosign.Policy{Keys: []string{keys[0], keys[0]}}).VerifyWitnesses(newCP.Signed, extras.Cosignatures); err == nil {
		t.Fatal("accepted repeated trusted witness in policy")
	}
	aliasSeed := sha256.Sum256([]byte("test witness " + witnesses[1].Name))
	alias, err := cosign.NewSigner("witness.example/alias", "ed25519", aliasSeed[:])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (cosign.Policy{Keys: []string{keys[1], alias.VerifierKey()}}).VerifyWitnesses(newCP.Signed, extras.Cosignatures); err == nil {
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
		_, err = policy.VerifyWitnesses(saved.Signed, saved.Extras.Cosignatures)
		return err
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
		if _, err := (cosign.Policy{Keys: []string{route.VerifierKey}}).VerifyWitnesses(retrieved, nil); err != nil {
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
	cp, err := cosign.ParseCheckpoint(head.Signed)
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
	body := string(cp.Body)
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

// setWitnessClock changes the time of a witness between requests.
func setWitnessClock(w *Witness, at time.Time) { w.clock = func() time.Time { return at } }

func TestWitnessClientAsksOnlyMissingWitnesses(t *testing.T) {
	log := testStore(t)
	private, public := testLogKeys(t, logOrigin)
	first := addTestOrg(t, log, private, logOrigin, "alpha")
	var routes []WitnessEndpoint
	var asked [2]atomic.Int32
	var down atomic.Bool
	down.Store(true)
	for i, name := range []string{"witness.example/one", "witness.example/two"} {
		signer := signerForTest(t, name, "ed25519")
		h := openTestWitness(t, filepath.Join(t.TempDir(), "witness.sqlite"), signer, public).Handler()
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			asked[i].Add(1)
			if i == 1 && down.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			h.ServeHTTP(w, r)
		}))
		t.Cleanup(server.Close)
		routes = append(routes, WitnessEndpoint{server.URL, signer.VerifierKey()})
	}
	client, err := NewWitnessClient(routes, 1, StoreConsistency(log))
	if err != nil {
		t.Fatal(err)
	}
	attachMissing := func() Cosigning {
		t.Helper()
		cp, err := latestCheckpoint(t.Context(), log)
		if err != nil {
			t.Fatal(err)
		}
		result, err := AttachMissingCosignatures(t.Context(), log, cp, client)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	if result := attachMissing(); len(result.Cosignatures) != 1 || len(result.Failures) != 1 || result.Failures[0].Witness != 2 {
		t.Fatalf("a failing witness was hidden by the quorum: %+v", result)
	}
	down.Store(false)
	if result := attachMissing(); len(result.Cosignatures) != 2 || len(result.Failures) != 0 {
		t.Fatalf("the missing witness was not asked again: %+v", result)
	}
	if one, two := asked[0].Load(), asked[1].Load(); one != 1 || two != 2 {
		t.Fatalf("witnesses were asked %d and %d times", one, two)
	}

	// The witnesses go on to a larger tree. Asking again for the first one names it.
	addTestOrg(t, log, private, logOrigin, "beta")
	attachMissing()
	result, err := client.collect(t.Context(), first.Signed, nil)
	var larger *LargerTreeError
	if err == nil || len(result.Failures) != 2 || !errors.As(err, &larger) || larger.Size != 2 {
		t.Fatalf("a larger witnessed tree was not reported: %+v %v", result, err)
	}
	var conflict *ConflictError
	if !errors.As(err, &conflict) {
		t.Fatalf("no conflict: %v", err)
	}
	if head, err := tlog.VerifyCheckpoint(conflict.Checkpoint, logOrigin, public); err != nil || head.Size != 2 {
		t.Fatalf("the larger tree is not proved: %+v %v", head, err)
	}
}

// A refused log learns which tree the witness holds, whether its own is of the same
// size or larger.
func TestWitnessClientShowsWhatARefusalRestsOn(t *testing.T) {
	log, fork := testStore(t), testStore(t)
	private, public := testLogKeys(t, logOrigin)
	accepted := addTestOrg(t, log, private, logOrigin, "alpha")
	signer := signerForTest(t, "witness.example/one", "mldsa44")
	h := openTestWitness(t, filepath.Join(t.TempDir(), "witness.sqlite"), signer, public).Handler()
	checkStatus(t, witnessPost(h, accepted.Signed, 0), http.StatusOK)
	server := httptest.NewServer(http.StripPrefix("/prefix", h))
	t.Cleanup(server.Close)
	client, err := NewWitnessClient([]WitnessEndpoint{{server.URL + "/prefix/", signer.VerifierKey()}}, 1, StoreConsistency(fork))
	if err != nil {
		t.Fatal(err)
	}
	for _, org := range []string{"wrong", "beta"} {
		_, err := client.collect(t.Context(), addTestOrg(t, fork, private, logOrigin, org).Signed, nil)
		var conflict *ConflictError
		if !errors.As(err, &conflict) {
			t.Fatalf("no conflict: %v", err)
		}
		if head, err := tlog.VerifyCheckpoint(conflict.Checkpoint, logOrigin, public); err != nil || head.Size != 1 || head.Root != accepted.Head.Root {
			t.Fatalf("the refusal shows %+v %v", head, err)
		}
	}
}

func TestWitnessKeepsProofOfFork(t *testing.T) {
	log, fork := testStore(t), testStore(t)
	private, public := testLogKeys(t, logOrigin)
	accepted := addTestOrg(t, log, private, logOrigin, "alpha")
	conflicting := addTestOrg(t, fork, private, logOrigin, "wrong")
	another := addTestOrg(t, fork, private, logOrigin, "beta")
	w := openTestWitness(t, filepath.Join(t.TempDir(), "witness.sqlite"), signerForTest(t, "witness.example/one", "mldsa44"), public)
	var logged bytes.Buffer
	w.Logger = slog.New(slog.NewTextHandler(&logged, nil))
	h := w.Handler()
	get := func() *httptest.ResponseRecorder {
		res := httptest.NewRecorder()
		h.ServeHTTP(res, httptest.NewRequest(http.MethodGet, fmt.Sprintf("/%x/fork", sha256.Sum256([]byte(logOrigin))), nil))
		return res
	}
	checkStatus(t, witnessPost(h, accepted.Signed, 0), http.StatusOK)

	// A larger tree with a wrong proof proves nothing.
	checkStatus(t, witnessPost(h, another.Signed, 1), http.StatusUnprocessableEntity)
	if text := logged.String(); !strings.Contains(text, "consistency proof") || strings.Contains(text, "FORKED") || !strings.Contains(text, "submitted_size=2") {
		t.Fatalf("a wrong proof was not logged as one: %s", text)
	}
	checkStatus(t, get(), http.StatusNotFound)

	logged.Reset()
	checkStatus(t, witnessPost(h, conflicting.Signed, 0), http.StatusConflict)
	checkStatus(t, witnessPost(h, conflicting.Signed, 1), http.StatusUnprocessableEntity)
	if text := logged.String(); strings.Count(text, "FORKED LOG") != 2 || !strings.Contains(text, logOrigin) {
		t.Fatalf("a fork was not logged: %s", text)
	}
	res := get()
	checkStatus(t, res, http.StatusOK)
	var pair forkEvidence
	if err := canon.Decode(res.Body.Bytes(), &pair); err != nil {
		t.Fatal(err)
	}
	if pair.Accepted != string(accepted.Signed) || pair.Conflicting != string(conflicting.Signed) || pair.Proof == nil || len(pair.Proof) != 0 {
		t.Fatalf("wrong evidence of a fork: %+v", pair)
	}
}

// A log that was restored from an old copy usually comes back with a tree that is
// larger than the witnessed one, and with a proof from its own history.
func TestWitnessKeepsProofOfLargerFork(t *testing.T) {
	log, fork := testStore(t), testStore(t)
	private, public := testLogKeys(t, logOrigin)
	const largest = 9
	var accepted, forked [largest + 1]store.Checkpoint
	for size := 1; size <= largest; size++ {
		org := string(rune('a' + size))
		accepted[size] = addTestOrg(t, log, private, logOrigin, org)
		if size == 1 {
			org = "other"
		}
		forked[size] = addTestOrg(t, fork, private, logOrigin, org)
	}
	signer := signerForTest(t, "witness.example/one", "ed25519")
	for from := 1; from < largest; from++ {
		for to := from + 1; to <= largest; to++ {
			w := openTestWitness(t, filepath.Join(t.TempDir(), "witness.sqlite"), signer, public)
			var logged bytes.Buffer
			w.Logger = slog.New(slog.NewTextHandler(&logged, nil))
			h := w.Handler()
			evidence := func() *httptest.ResponseRecorder {
				res := httptest.NewRecorder()
				h.ServeHTTP(res, httptest.NewRequest(http.MethodGet, fmt.Sprintf("/%x/fork", sha256.Sum256([]byte(logOrigin))), nil))
				return res
			}
			checkStatus(t, witnessPost(h, accepted[from].Signed, 0), http.StatusOK)
			proof, err := StoreConsistency(fork)(t.Context(), int64(from), int64(to))
			if err != nil {
				t.Fatal(err)
			}

			// Anyone can send a checkpoint of the log with hashes that they made up.
			wrong := slices.Clone(proof.Hashes)
			wrong[0][0] ^= 1
			checkStatus(t, witnessPost(h, accepted[to].Signed, int64(from), wrong...), http.StatusUnprocessableEntity)
			checkStatus(t, evidence(), http.StatusNotFound)

			logged.Reset()
			checkStatus(t, witnessPost(h, forked[to].Signed, int64(from), proof.Hashes...), http.StatusUnprocessableEntity)
			signature := strings.Fields(string(forked[to].Signed))
			if !strings.Contains(logged.String(), signature[len(signature)-1]) {
				t.Errorf("%d to %d: the signed checkpoint is not in the log line: %s", from, to, logged.String())
			}
			if from&(from-1) == 0 { // The proof does not name the old root.
				checkStatus(t, evidence(), http.StatusNotFound)
				continue
			}
			res := evidence()
			checkStatus(t, res, http.StatusOK)
			var found forkEvidence
			if err := canon.Decode(res.Body.Bytes(), &found); err != nil {
				t.Fatal(err)
			}
			if found.Accepted != string(accepted[from].Signed) || found.Conflicting != string(forked[to].Signed) ||
				!slices.Equal(found.Proof, proof.Hashes) || !strings.Contains(logged.String(), "FORKED LOG") {
				t.Errorf("%d to %d: wrong evidence of a fork: %+v", from, to, found)
			}
		}
	}
}

type forkEvidence struct {
	Accepted    string      `json:"accepted"`
	Conflicting string      `json:"conflicting"`
	Proof       []tlog.Hash `json:"proof"`
}

// The cosignatures that arrived in time are kept when a witness is too slow.
func TestSlowWitnessDoesNotCostTheOthers(t *testing.T) {
	private, public := testLogKeys(t, logOrigin)
	good := signerForTest(t, "witness.example/one", "ed25519")
	w := openTestWitness(t, filepath.Join(t.TempDir(), "witness.sqlite"), good, public)
	server := httptest.NewServer(w.Handler())
	defer server.Close()
	stop := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-stop }))
	defer slow.Close()
	defer close(stop)
	routes := []WitnessEndpoint{{server.URL, good.VerifierKey()}, {slow.URL, signerForTest(t, "witness.example/slow", "ed25519").VerifierKey()}}
	for _, test := range []struct {
		name    string
		require int
		met     bool
	}{{"quorum met", 1, true}, {"quorum not met", 2, false}} {
		t.Run(test.name, func(t *testing.T) {
			log := testStore(t)
			cp := addTestOrg(t, log, private, logOrigin, "alpha")
			client, err := NewWitnessClient(routes, test.require, StoreConsistency(log))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			result, err := AttachCosignatures(ctx, log, cp, client)
			if (err == nil) != test.met || (err != nil && !errors.Is(err, context.DeadlineExceeded)) {
				t.Errorf("unexpected result: %v", err)
			}
			if len(result.Cosignatures) != 1 || len(result.Failures) != 1 || result.Failures[0].Witness != 2 {
				t.Errorf("wrong account of the round: %+v", result)
			}
			saved, err := latestCheckpoint(t.Context(), log)
			if err != nil || len(saved.Extras.Cosignatures) != 1 {
				t.Errorf("%d cosignatures are stored: %v", len(saved.Extras.Cosignatures), err)
			}
		})
	}
}

func TestWitnessLogsStorageFailure(t *testing.T) {
	log := testStore(t)
	private, public := testLogKeys(t, logOrigin)
	cp := addTestOrg(t, log, private, logOrigin, "alpha")
	w := openTestWitness(t, filepath.Join(t.TempDir(), "witness.sqlite"), signerForTest(t, "witness.example/one", "ed25519"), public)
	var logged bytes.Buffer
	w.Logger = slog.New(slog.NewTextHandler(&logged, nil))
	checkStatus(t, witnessPost(w.Handler(), cp.Signed, 0), http.StatusOK)
	if _, err := w.db.ExecContext(t.Context(), "UPDATE witness_checkpoints SET cosignature='damaged'"); err != nil {
		t.Fatal(err)
	}
	checkStatus(t, witnessPost(w.Handler(), cp.Signed, 1), http.StatusInternalServerError)
	if text := logged.String(); !strings.Contains(text, "invalid stored witness checkpoint") || !strings.Contains(text, logOrigin) {
		t.Fatalf("a storage failure was not logged with its cause: %s", text)
	}
}

func TestWitnessReusesRecentCosignature(t *testing.T) {
	log := testStore(t)
	private, public := testLogKeys(t, logOrigin)
	cp := addTestOrg(t, log, private, logOrigin, "alpha")
	redated, err := checkpointAt(t, log, private, testTime.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		algorithm string
		covers    bool // Whether the cosignature also covers a checkpoint of the same tree with another time.
	}{{"mldsa44", true}, {"ed25519", false}} {
		t.Run(test.algorithm, func(t *testing.T) {
			w := openTestWitness(t, filepath.Join(t.TempDir(), "witness.sqlite"), signerForTest(t, "witness.example/one", test.algorithm), public)
			post := func(signed []byte, from int64, age time.Duration) string {
				t.Helper()
				setWitnessClock(w, testTime.Add(age))
				res := witnessPost(w.Handler(), signed, from)
				checkStatus(t, res, http.StatusOK)
				return res.Body.String()
			}
			first := post(cp.Signed, 0, 0)
			// A second connection holds the write lock: a repeated submission must not need it.
			tx, err := w.db.BeginTx(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			again := post(cp.Signed, 1, 59*time.Second)
			if err := tx.Rollback(); err != nil {
				t.Fatal(err)
			}
			if again != first {
				t.Fatal("signed again within the reuse time")
			}
			if reused := post(redated, 1, 59*time.Second) == first; reused != test.covers {
				t.Fatalf("re-dated checkpoint: reused %t", reused)
			}
			if post(cp.Signed, 1, 3*time.Minute) == first {
				t.Fatal("gave out an old cosignature")
			}
		})
	}
}

func checkpointAt(t *testing.T, s store.Store, private string, at time.Time) (signed []byte, err error) {
	t.Helper()
	err = s.View(t.Context(), func(r store.Reader) error {
		_, signed, err = tlog.NewCheckpoint(r, logOrigin, private, at)
		return err
	})
	return signed, err
}

func TestWitnessStateFormat(t *testing.T) {
	_, public := testLogKeys(t, logOrigin)
	signer := signerForTest(t, "witness.example/one", "ed25519")
	marks := func(db *sql.DB) (application, version int) {
		t.Helper()
		if err := errors.Join(db.QueryRow("PRAGMA application_id").Scan(&application), db.QueryRow("PRAGMA user_version").Scan(&version)); err != nil {
			t.Fatal(err)
		}
		return application, version
	}
	legacy := witnessTables + "INSERT INTO witness_identity VALUES (1, '" + signer.VerifierKey() + "');"
	for _, test := range []struct {
		name, setup, want string
	}{
		{"unmarked layout", legacy, ""},
		{"newer version", legacy + fmt.Sprintf("PRAGMA application_id=%d; PRAGMA user_version=%d;", witnessApplicationID, witnessStateVersion+1), "format version 2"},
		{"log database", "CREATE TABLE leaves (idx INTEGER PRIMARY KEY, body BLOB);", "belongs to another program"},
		{"log database a witness once used", "CREATE TABLE leaves (idx INTEGER PRIMARY KEY, body BLOB);" + legacy, "belongs to another program"},
		{"marked by another program", legacy + "PRAGMA application_id=7;", "belongs to another program"},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.sqlite")
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			db, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if _, err := db.Exec(test.setup); err != nil {
				t.Fatal(err)
			}
			application, version := marks(db)
			if _, err := InitWitness(t.Context(), path, signer, []string{public}, time.Now); err == nil {
				t.Fatal("initialised a file that is in use")
			}
			w, err := OpenWitness(t.Context(), path, signer, []string{public}, time.Now)
			if test.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				w.Close()
				application, version = witnessApplicationID, witnessStateVersion
				openTestWitness(t, path, signer, public) // It opens again, now by its marks.
			} else if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("wrong refusal: %v", err)
			}
			if a, v := marks(db); a != application || v != version {
				t.Fatalf("the file is marked %d, version %d", a, v)
			}
		})
	}
}

// readOnlyStore refuses every change, like a full disk.
type readOnlyStore struct{ store.Store }

var errDiskFull = errors.New("the disk is full")

func (readOnlyStore) Update(context.Context, func(store.Writer) error) error { return errDiskFull }

func TestUnsavedCosignaturesAreNotAQuorumFailure(t *testing.T) {
	log := testStore(t)
	private, public := testLogKeys(t, logOrigin)
	cp := addTestOrg(t, log, private, logOrigin, "alpha")
	signer := signerForTest(t, "witness.example/one", "ed25519")
	server := httptest.NewServer(openTestWitness(t, filepath.Join(t.TempDir(), "witness.sqlite"), signer, public).Handler())
	defer server.Close()
	down := httptest.NewServer(http.NotFoundHandler())
	defer down.Close()
	routes := []WitnessEndpoint{{server.URL, signer.VerifierKey()}, {down.URL, signerForTest(t, "witness.example/down", "ed25519").VerifierKey()}}
	for _, test := range []struct {
		name            string
		log             store.Store
		require         int
		unmet, notSaved bool
	}{
		{"quorum met and saved", log, 1, false, false},
		{"quorum met, not saved", readOnlyStore{log}, 1, false, true},
		{"quorum not met, saved", log, 2, true, false},
		{"quorum not met, not saved", readOnlyStore{log}, 2, true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			client, err := NewWitnessClient(routes, test.require, StoreConsistency(log))
			if err != nil {
				t.Fatal(err)
			}
			result, err := AttachCosignatures(t.Context(), test.log, cp, client)
			var unsaved *SaveError
			if errors.Is(err, ErrWitnessQuorum) != test.unmet || errors.As(err, &unsaved) != test.notSaved || errors.Is(err, errDiskFull) != test.notSaved {
				t.Errorf("wrong error: %v", err)
			}
			if len(result.Cosignatures) != 1 || len(result.Failures) != 1 || result.Failures[0].Witness != 2 {
				t.Errorf("wrong account of the round: %+v", result)
			}
		})
	}
}
