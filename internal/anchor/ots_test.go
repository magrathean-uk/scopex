package anchor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/canon"
	"github.com/magrathean-uk/scopex/internal/store"
)

type testHeaders map[uint32]BitcoinHeader

func (h testHeaders) Header(_ context.Context, height uint32) (BitcoinHeader, error) {
	if header, ok := h[height]; ok {
		return header, nil
	}
	return BitcoinHeader{}, errors.New("no test header at that height")
}

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func blockID(header BitcoinHeader) string {
	hash := sha256.Sum256(header[:])
	hash = sha256.Sum256(hash[:])
	slices.Reverse(hash[:])
	return hex.EncodeToString(hash[:])
}

func TestPublishedOpenTimestampsProofs(t *testing.T) {
	for _, example := range []struct {
		input, file string
		height      uint32
		knownID     string
	}{
		{"", "empty.ots", 129405, "0000000000000b4ad5e27dd5024232e2de475cbafd484744bf92228e7a7c7941"},
		{"hello-world.txt", "hello-world.txt.ots", 358391, "000000000000000003e892881a8cdcdc117c06d444057c98b6f04a9ee75a2319"},
	} {
		t.Run(example.file, func(t *testing.T) {
			var input []byte
			if example.input != "" {
				input = fixture(t, example.input)
			}
			proof := fixture(t, example.file)
			raw, err := hex.DecodeString(strings.TrimSpace(string(fixture(t, fmt.Sprintf("%d.header", example.height)))))
			if err != nil || len(raw) != 80 {
				t.Fatal("invalid published Bitcoin header fixture")
			}
			header := BitcoinHeader(raw)
			if blockID(header) != example.knownID {
				t.Fatal("published Bitcoin header hash mismatch")
			}
			headers := testHeaders{example.height: header}
			digest := sha256.Sum256(input)
			result, err := VerifyTimestamp(t.Context(), proof, digest, headers)
			if err != nil || result.Height != example.height || result.Time.IsZero() || result.Time.Location() != time.UTC {
				t.Fatalf("published proof did not verify: %v %v", result, err)
			}
			for i := range proof {
				if _, err := VerifyTimestamp(t.Context(), proof[:i], digest, headers); err == nil {
					t.Fatalf("verified truncated proof ending at byte %d", i)
				}
			}
			for _, invalid := range [][]byte{append(bytes.Clone(proof), 0), proof[:len(proof)-1]} {
				if _, err := VerifyTimestamp(t.Context(), invalid, digest, headers); err == nil {
					t.Fatal("accepted malformed detached proof")
				}
			}
			wrong := sha256.Sum256([]byte("other content"))
			if _, err := VerifyTimestamp(t.Context(), proof, wrong, headers); err == nil {
				t.Fatal("accepted wrong detached digest")
			}
			if _, err := VerifyTimestamp(t.Context(), proof, digest, testHeaders{}); !errors.Is(err, ErrHeaderSource) {
				t.Fatalf("failed header lookup was not named: %v", err)
			}
			header[36] ^= 1
			if _, err := VerifyTimestamp(t.Context(), proof, digest, testHeaders{example.height: header}); err == nil || errors.Is(err, ErrHeaderSource) {
				t.Fatalf("wrong error for a wrong Bitcoin merkle root: %v", err)
			}
		})
	}
	pending := fixture(t, "incomplete.txt.ots")
	digest := sha256.Sum256(fixture(t, "incomplete.txt"))
	if _, err := VerifyTimestamp(t.Context(), pending, digest, testHeaders{}); !errors.Is(err, ErrTimestampPending) {
		t.Fatalf("published pending proof was not recognised: %v", err)
	}
}

func testAttestation(tag string, payload []byte) []byte {
	return appendVarBytes(append([]byte{0}, tag...), payload)
}

func pendingTree(base string) []byte {
	return testAttestation(pendingTag, appendVarBytes(nil, []byte(base)))
}

func commitmentHeader(commitment [32]byte) BitcoinHeader {
	var header BitcoinHeader
	copy(header[36:68], commitment[:])
	binary.LittleEndian.PutUint32(header[68:72], uint32(testTime.Unix()))
	return header
}

func TestOpenTimestampsRejectsReorderedOperations(t *testing.T) {
	digest := sha256.Sum256([]byte("signed checkpoint"))
	const height = 1024
	attestation := testAttestation(bitcoinTag, binary.AppendUvarint(nil, height))
	proof := func(operations []byte) []byte {
		return slices.Concat([]byte(detachedHeader), digest[:], operations, attestation)
	}
	valid := proof([]byte{otsAppend, 1, 'A', otsAppend, 1, 'B', otsSHA256})
	invalid := proof([]byte{otsAppend, 1, 'B', otsAppend, 1, 'A', otsSHA256})
	root := sha256.Sum256(append(bytes.Clone(digest[:]), 'A', 'B'))
	headers := testHeaders{height: commitmentHeader(root)}
	if _, err := VerifyTimestamp(t.Context(), valid, digest, headers); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyTimestamp(t.Context(), invalid, digest, headers); err == nil {
		t.Fatal("reordered commitment operations verified")
	}
	var tooDeep []byte
	for range maxProofDepth + 1 {
		tooDeep = append(tooDeep, otsSHA256)
	}
	for _, invalid := range [][]byte{
		proof(tooDeep),
		proof([]byte{otsAppend, 0x81, 0, 'A', otsSHA256}), // Noncanonical varuint.
		proof([]byte{otsAppend, 0}),
		proof([]byte{otsFork, otsFork}),
		proof([]byte{otsAppend, 0xff, 0xff, 0x7f}),
	} {
		if _, err := VerifyTimestamp(t.Context(), invalid, digest, headers); err == nil {
			t.Fatal("malformed operations verified")
		}
	}
}

func TestCalendarUpgradeAndExplorerLookup(t *testing.T) {
	digest := sha256.Sum256([]byte("checkpoint to stamp"))
	header := commitmentHeader(digest)
	id := blockID(header)
	const height = 911234
	var unknownContacted, knownContacted atomic.Int32
	unknown := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		unknownContacted.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer unknown.Close()
	var calendar *httptest.Server
	calendar = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/calendar/digest":
			raw, err := io.ReadAll(io.LimitReader(r.Body, 33))
			if err != nil || !bytes.Equal(raw, digest[:]) || r.Header.Get("Accept") != otsMedia {
				t.Error("calendar did not receive the exact checkpoint digest and media type")
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Write(slices.Concat([]byte{otsFork}, pendingTree(unknown.URL), pendingTree(calendar.URL+"/calendar/")))
		case r.Method == http.MethodGet && r.URL.Path == "/calendar/timestamp/"+hex.EncodeToString(digest[:]):
			if knownContacted.Add(1) == 1 {
				// A calendar cannot upgrade with a validly encoded but unrelated
				// path, even if its attestation names a real trusted header.
				w.Write(slices.Concat([]byte{otsSHA256}, testAttestation(bitcoinTag, binary.AppendUvarint(nil, height))))
				return
			}
			w.Write(testAttestation(bitcoinTag, binary.AppendUvarint(nil, height)))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer calendar.Close()
	explorer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case fmt.Sprintf("/api/block-height/%d", height):
			fmt.Fprintln(w, id)
		case "/api/block/" + id + "/header":
			fmt.Fprintf(w, "%x\n", header)
		default:
			http.NotFound(w, r)
		}
	}))
	defer explorer.Close()
	headers, err := NewExplorerHeaders(explorer.URL + "/api")
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewTimestampClient([]string{calendar.URL + "/calendar"}, nil, HTTPCalendars{})
	if err != nil {
		t.Fatal(err)
	}
	proof, err := client.Submit(t.Context(), digest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyTimestamp(t.Context(), proof, digest, headers); !errors.Is(err, ErrTimestampPending) {
		t.Fatalf("submitted proof should be pending: %v", err)
	}
	if forged, _, err := client.Upgrade(t.Context(), proof, digest, headers); err == nil || errors.Is(err, ErrTimestampPending) || len(forged) != 0 {
		t.Fatalf("forged upgrade was accepted: %v", err)
	}
	upgraded, attestation, err := client.Upgrade(t.Context(), proof, digest, headers)
	if err != nil || attestation.Height != height || unknownContacted.Load() != 0 || knownContacted.Load() != 2 {
		t.Fatalf("upgrade failed or consulted a proof-controlled endpoint: %v %v", attestation, err)
	}
	if _, err := VerifyTimestamp(t.Context(), upgraded, digest, testHeaders{height: header}); err != nil {
		t.Fatalf("upgraded proof did not verify offline: %v", err)
	}
}

type testCalendar struct {
	submit func([32]byte) ([]byte, error)
	lookup func([]byte) ([]byte, error)
}

func (c testCalendar) Submit(_ context.Context, _ string, d [32]byte) ([]byte, error) {
	return c.submit(d)
}

func (c testCalendar) Lookup(_ context.Context, _ string, d []byte) ([]byte, error) {
	return c.lookup(d)
}

func TestAnchorerResumesPendingCheckpointAndPreservesExtras(t *testing.T) {
	s := testStore(t)
	private, _ := testLogKeys(t, logOrigin)
	first := addTestOrg(t, s, private, logOrigin, "alpha")
	digest := canon.Sum(first.Signed)
	const url = "https://calendar.example.test"
	const height = 123456
	config := AnchorConfig{
		ProgressPath: filepath.Join(t.TempDir(), "progress.json"),
		Headers:      testHeaders{height: commitmentHeader(digest)},
	}
	client, err := NewTimestampClient([]string{url}, nil, testCalendar{
		submit: func(got [32]byte) ([]byte, error) {
			if got != digest {
				t.Error("replaced the in-flight checkpoint")
			}
			return pendingTree(url), nil
		},
		lookup: func(got []byte) ([]byte, error) {
			if !bytes.Equal(got, digest[:]) {
				t.Error("queried the wrong in-flight commitment")
			}
			return testAttestation(bitcoinTag, binary.AppendUvarint(nil, height)), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	config.Timestamps = client

	if err := AnchorOnce(t.Context(), s, config); !errors.Is(err, ErrTimestampPending) {
		t.Fatalf("expected durable pending proof: %v", err)
	}
	cosig := []byte("opaque witness evidence")
	err = s.Update(t.Context(), func(w store.Writer) error {
		cp, err := w.Checkpoint(first.Head.Size)
		if err != nil || len(cp.Extras.TimestampProof) == 0 {
			return errors.New("pending timestamp missing")
		}
		cp.Extras.Cosignatures = [][]byte{cosig}
		return w.SaveCheckpoint(cp.Signed, cp.Extras)
	})
	if err != nil {
		t.Fatal(err)
	}
	second := addTestOrg(t, s, private, logOrigin, "beta")
	if err := AnchorOnce(t.Context(), s, config); err != nil {
		t.Fatal(err)
	}
	err = s.View(t.Context(), func(r store.Reader) error {
		old, err := r.Checkpoint(first.Head.Size)
		if err != nil {
			return err
		}
		if len(old.Extras.Cosignatures) != 1 || !bytes.Equal(old.Extras.Cosignatures[0], cosig) {
			return errors.New("timestamp update lost the concurrent witness evidence")
		}
		if _, err := VerifyTimestamp(t.Context(), old.Extras.TimestampProof, digest, config.Headers); err != nil {
			return err
		}
		newCP, err := r.LatestCheckpoint()
		if err != nil {
			return err
		}
		if !bytes.Equal(second.Signed, newCP.Signed) || len(newCP.Extras.TimestampProof) != 0 {
			return errors.New("stored upgrade against the wrong checkpoint")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestUpgradeSeparatesOutagesFromPendingProofs(t *testing.T) {
	s := testStore(t)
	private, _ := testLogKeys(t, logOrigin)
	cp := addTestOrg(t, s, private, logOrigin, "alpha")
	digest := canon.Sum(cp.Signed)
	const url = "https://calendar.example.test"
	const height = 123
	var reply []byte
	var lookupErr error
	client, err := NewTimestampClient([]string{url}, nil, testCalendar{
		submit: func([32]byte) ([]byte, error) { return pendingTree(url), nil },
		lookup: func([]byte) ([]byte, error) { return reply, lookupErr },
	})
	if err != nil {
		t.Fatal(err)
	}
	config := AnchorConfig{Timestamps: client, Headers: testHeaders{}, ProgressPath: filepath.Join(t.TempDir(), "progress.json")}
	if err := AnchorOnce(t.Context(), s, config); !errors.Is(err, ErrTimestampPending) {
		t.Fatal(err)
	}
	confirmed := testAttestation(bitcoinTag, binary.AppendUvarint(nil, height))
	for _, test := range []struct {
		name  string
		reply []byte
		err   error
		want  error
	}{
		{"calendar has no proof yet", nil, ErrTimestampPending, ErrTimestampPending},
		{"calendar sends a pending tree", pendingTree(url), nil, ErrTimestampPending},
		{"calendar outage", nil, errors.New("calendar returned HTTP 503"), ErrCalendar},
		{"unreadable calendar reply", []byte("<html>"), nil, ErrCalendar},
		{"header source outage", confirmed, nil, ErrHeaderSource},
	} {
		reply, lookupErr = test.reply, test.err
		err := AnchorOnce(t.Context(), s, config)
		if !errors.Is(err, test.want) || (test.want != ErrTimestampPending && errors.Is(err, ErrTimestampPending)) {
			t.Errorf("%s: %v", test.name, err)
		}
	}
	// The stored proof is still there and completes once the outage is over.
	config.Headers = testHeaders{height: commitmentHeader(digest)}
	if err := AnchorOnce(t.Context(), s, config); err != nil {
		t.Fatalf("proof did not survive the outages: %v", err)
	}
}

// partialOutage has one calendar that still waits and one that is down.
type partialOutage struct{}

func (partialOutage) Submit(_ context.Context, base string, _ [32]byte) ([]byte, error) {
	return pendingTree(base), nil
}

func (partialOutage) Lookup(_ context.Context, base string, _ []byte) ([]byte, error) {
	if base == "https://down.example.test" {
		return nil, errors.New("calendar returned HTTP 503")
	}
	return nil, ErrTimestampPending
}

func TestUpgradeReportsOutageBesidePendingProof(t *testing.T) {
	client, err := NewTimestampClient([]string{"https://down.example.test", "https://waiting.example.test"}, nil, partialOutage{})
	if err != nil {
		t.Fatal(err)
	}
	digest := canon.Sum([]byte("checkpoint"))
	proof, err := client.Submit(t.Context(), digest)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = client.Upgrade(t.Context(), proof, digest, testHeaders{})
	if !errors.Is(err, ErrTimestampPending) || !errors.Is(err, ErrCalendar) || !strings.Contains(err.Error(), "HTTP 503") {
		t.Fatalf("a pending proof hid the calendar outage: %v", err)
	}
}

type testClock func(context.Context, time.Duration) error

func (f testClock) Wait(ctx context.Context, delay time.Duration) error { return f(ctx, delay) }

func TestAnchorerBackoffAndCancellation(t *testing.T) {
	s := testStore(t)
	private, _ := testLogKeys(t, logOrigin)
	cp := addTestOrg(t, s, private, logOrigin, "alpha")
	digest := canon.Sum(cp.Signed)
	const url = "https://calendar.example.test"
	const height = 123
	var lookups int
	client, err := NewTimestampClient([]string{url}, nil, testCalendar{
		submit: func([32]byte) ([]byte, error) { return pendingTree(url), nil },
		lookup: func([]byte) ([]byte, error) {
			lookups++
			if lookups < 3 {
				return nil, ErrTimestampPending
			}
			return testAttestation(bitcoinTag, binary.AppendUvarint(nil, height)), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	delays := []time.Duration{time.Second, 2 * time.Second, 3 * time.Second, time.Minute}
	clock := testClock(func(_ context.Context, delay time.Duration) error {
		if len(delays) == 0 || delay != delays[0] {
			t.Fatalf("unexpected retry delay: %v, remaining %v", delay, delays)
		}
		delays = delays[1:]
		if len(delays) == 0 {
			cancel()
			return ctx.Err()
		}
		return nil
	})
	err = RunAnchorer(ctx, s, clock, AnchorConfig{
		Timestamps: client, Headers: testHeaders{height: commitmentHeader(digest)},
		ProgressPath: filepath.Join(t.TempDir(), "progress.json"),
		Interval:     time.Minute, RetryMin: time.Second, RetryMax: 3 * time.Second,
	})
	if !errors.Is(err, context.Canceled) || len(delays) != 0 {
		t.Fatalf("anchorer failed to run to cancellation: %v", err)
	}
}

func TestAnchorerDoesNotPersistUnverifiedImmediateProof(t *testing.T) {
	s := testStore(t)
	private, _ := testLogKeys(t, logOrigin)
	cp := addTestOrg(t, s, private, logOrigin, "alpha")
	digest := canon.Sum(cp.Signed)
	const height = 123
	const url = "https://calendar.example.test"
	attestation := testAttestation(bitcoinTag, binary.AppendUvarint(nil, height))
	var valid atomic.Bool
	client, err := NewTimestampClient([]string{url}, nil, testCalendar{
		submit: func([32]byte) ([]byte, error) {
			if valid.Load() {
				return attestation, nil
			}
			return append([]byte{otsSHA256}, attestation...), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	config := AnchorConfig{
		Timestamps: client, Headers: testHeaders{height: commitmentHeader(digest)},
		ProgressPath: filepath.Join(t.TempDir(), "progress.json"),
	}
	if err := AnchorOnce(t.Context(), s, config); err == nil || errors.Is(err, ErrTimestampPending) {
		t.Fatalf("forged immediate proof accepted: %v", err)
	}
	if err := s.View(t.Context(), func(r store.Reader) error {
		cp, err := r.LatestCheckpoint()
		if err == nil && len(cp.Extras.TimestampProof) != 0 {
			return errors.New("unverified immediate proof persisted")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	valid.Store(true)
	if err := AnchorOnce(t.Context(), s, config); err != nil {
		t.Fatalf("valid immediate proof could not recover submission: %v", err)
	}
}

func TestAnchorHTTPRejectsRedirectsAndOversizedResponses(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/redirect/") {
			http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
			return
		}
		fmt.Fprint(w, strings.Repeat("a", maxCalendarReply+1))
	}))
	defer s.Close()
	var digest [32]byte
	for _, path := range []string{"/redirect", "/oversized"} {
		if _, err := (HTTPCalendars{}).Submit(t.Context(), s.URL+path, digest); err == nil {
			t.Fatalf("accepted invalid calendar response from %s", path)
		}
	}
	if hits.Load() != 0 {
		t.Fatal("calendar transport followed a redirect")
	}
}
