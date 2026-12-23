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

// realBlock is a published proof with the block that confirms it. Its header has
// real proof of work, which a test cannot make.
func realBlock(t *testing.T) (digest [32]byte, tree []byte, height uint32, header BitcoinHeader) {
	t.Helper()
	digest = sha256.Sum256(fixture(t, "hello-world.txt"))
	tree = fixture(t, "hello-world.txt.ots")[len(detachedHeader)+sha256.Size:]
	raw, err := hex.DecodeString(strings.TrimSpace(string(fixture(t, "358391.header"))))
	if err != nil {
		t.Fatal(err)
	}
	return digest, tree, 358391, BitcoinHeader(raw)
}

func testExplorer(t *testing.T, height uint32, header BitcoinHeader, tip uint32) *ExplorerHeaders {
	t.Helper()
	id := blockID(header)
	explorer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/blocks/tip/height":
			fmt.Fprintln(w, tip)
		case fmt.Sprintf("/api/block-height/%d", height):
			fmt.Fprintln(w, id)
		case "/api/block/" + id + "/header":
			fmt.Fprintf(w, "%x\n", header)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(explorer.Close)
	headers, err := NewExplorerHeaders(explorer.URL + "/api")
	if err != nil {
		t.Fatal(err)
	}
	return headers
}

func TestExplorerHeaderNeedsWorkAndDepth(t *testing.T) {
	_, _, height, header := realBlock(t)
	changed := func(change func(*BitcoinHeader)) BitcoinHeader {
		other := header
		change(&other)
		return other
	}
	const work, difficulty = "does not have the proof of work", "below the least difficulty"
	for _, test := range []struct {
		name   string
		height uint32
		header BitcoinHeader
		tip    uint32
		want   string // Empty: accepted.
	}{
		{"six confirmations", height, header, height + 5, ""},
		{"five confirmations", height, header, height + 4, "has 5 of 6 confirmations"},
		{"above the tip", height, header, height - 1, "not on the explorer's chain"},
		{"invented block", height, changed(func(h *BitcoinHeader) { h[36] ^= 1 }), height + 100, work},
		{"no difficulty", height, changed(func(h *BitcoinHeader) { binary.LittleEndian.PutUint32(h[72:], 0x207fffff) }), height + 100, difficulty},
		{"negative target", height, changed(func(h *BitcoinHeader) { binary.LittleEndian.PutUint32(h[72:], 0x18961686) }), height + 100, difficulty},
		{"old difficulty at a recent height", 911234, header, 911334, difficulty},
		{"old difficulty at a recent time", height, changed(func(h *BitcoinHeader) { binary.LittleEndian.PutUint32(h[68:], recentTime) }), height + 100, difficulty},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := testExplorer(t, test.height, test.header, test.tip).Header(t.Context(), test.height)
			if test.want == "" {
				if err != nil || got != test.header {
					t.Fatalf("refused a real header: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("wrong answer: %v", err)
			}
			if pending := strings.Contains(test.want, "confirmations"); errors.Is(err, ErrTimestampPending) != pending {
				t.Fatalf("wrong class: %v", err)
			}
		})
	}
}

func TestCalendarUpgradeAndExplorerLookup(t *testing.T) {
	digest, tree, height, header := realBlock(t)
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
				w.Write(slices.Concat([]byte{otsSHA256}, testAttestation(bitcoinTag, binary.AppendUvarint(nil, uint64(height)))))
				return
			}
			w.Write(tree)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer calendar.Close()
	headers := testExplorer(t, height, header, height+5)
	client, err := NewTimestampClient([]string{calendar.URL + "/calendar"}, nil, HTTPCalendars{})
	if err != nil {
		t.Fatal(err)
	}
	proof, err := client.Submit(t.Context(), digest, headers)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyTimestamp(t.Context(), proof, digest, headers); !errors.Is(err, ErrTimestampPending) || bytes.Contains(proof, []byte(unknown.URL)) {
		t.Fatalf("submitted proof should be pending at the configured calendar only: %v", err)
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

// twoCalendars has a hostile first calendar and an honest second one.
type twoCalendars struct {
	submit, lookup []byte
	digest         [32]byte
}

const (
	hostileCalendar = "https://hostile.example.test"
	honestCalendar  = "https://honest.example.test"
	honestHeight    = 850000
)

func (c twoCalendars) Submit(_ context.Context, base string, _ [32]byte) ([]byte, error) {
	if base == hostileCalendar {
		return c.submit, nil
	}
	return slices.Concat([]byte{otsAppend, 6}, []byte("honest"), []byte{otsSHA256}, pendingTree(honestCalendar)), nil
}

func (c twoCalendars) commitment() [32]byte {
	return sha256.Sum256(append(bytes.Clone(c.digest[:]), "honest"...))
}

func (c twoCalendars) Lookup(_ context.Context, base string, commitment []byte) ([]byte, error) {
	if want := c.commitment(); base == honestCalendar && bytes.Equal(commitment, want[:]) {
		return testAttestation(bitcoinTag, binary.AppendUvarint(nil, honestHeight)), nil
	}
	if c.lookup == nil {
		return nil, ErrTimestampPending
	}
	return c.lookup, nil
}

func TestHostileCalendarCannotBlockHonestOne(t *testing.T) {
	// forked puts n trees below one node. Each has its own path.
	forked := func(n int, tree func(i int) []byte) []byte {
		var out []byte
		for i := range n {
			if i < n-1 {
				out = append(out, otsFork)
			}
			out = append(out, otsAppend, 2, byte(i), byte(i>>8), otsSHA256)
			out = append(out, tree(i)...)
		}
		return out
	}
	invented := func(i int) []byte { return testAttestation(bitcoinTag, binary.AppendUvarint(nil, uint64(900000+i))) }
	pendingAt := func(url string) func(int) []byte { return func(int) []byte { return pendingTree(url) } }
	deep := bytes.Repeat([]byte{otsSHA256}, maxProofDepth-3)
	const deepHeight = honestHeight - 1
	for _, test := range []struct {
		name           string
		submit, lookup []byte
	}{
		{"many pending commitments of its own", forked(maxCalendarLookups, pendingAt(hostileCalendar)), nil},
		{"many pending commitments of the other", forked(maxCalendarLookups, pendingAt(honestCalendar)), nil},
		{"invented Bitcoin blocks", append([]byte{otsFork}, append(pendingTree(hostileCalendar), forked(maxHeaderLookups, invented)...)...), nil},
		{"a reply that fills the proof", forked(15, func(int) []byte { return append(bytes.Clone(deep), pendingTree(hostileCalendar)...) }), nil},
		{"an upgrade with invented blocks", pendingTree(hostileCalendar), forked(maxHeaderLookups, invented)},
		// The block is real, but the whole path to it is deeper than a proof may be.
		{"a confirmed path that is too deep", append(bytes.Clone(deep), pendingTree(hostileCalendar)...),
			append(bytes.Repeat([]byte{otsSHA256}, 8), testAttestation(bitcoinTag, binary.AppendUvarint(nil, deepHeight))...)},
	} {
		t.Run(test.name, func(t *testing.T) {
			digest := sha256.Sum256([]byte("checkpoint"))
			if _, err := parseTimestamp(test.submit, digest[:]); err != nil {
				t.Fatalf("the hostile reply must be well formed: %v", err)
			}
			calendars := twoCalendars{test.submit, test.lookup, digest}
			client, err := NewTimestampClient([]string{hostileCalendar, honestCalendar}, nil, calendars)
			if err != nil {
				t.Fatal(err)
			}
			deepest := digest
			for range len(deep) + 8 {
				deepest = sha256.Sum256(deepest[:])
			}
			headers := testHeaders{honestHeight: commitmentHeader(calendars.commitment()), deepHeight: commitmentHeader(deepest)}
			proof, err := client.Submit(t.Context(), digest, headers)
			if err != nil {
				t.Fatal(err)
			}
			proof, _, err = client.Upgrade(t.Context(), proof, digest, headers)
			if err != nil {
				t.Fatal(err)
			}
			if heights, err := AttestedHeights(proof, digest); err != nil || !slices.Equal(heights, []uint32{honestHeight}) {
				t.Fatalf("stored proof names other blocks: %v %v", heights, err)
			}
			if _, err := VerifyTimestamp(t.Context(), proof, digest, headers); err != nil {
				t.Fatalf("a reader refuses the stored proof: %v", err)
			}
		})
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
	proof, err := client.Submit(t.Context(), digest, testHeaders{})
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

// stuckLog is a log with one checkpoint whose proof waits at a calendar that
// never completes it.
func stuckLog(t *testing.T, now *time.Time) (s *store.SQLite, private string, first store.Checkpoint, config AnchorConfig) {
	t.Helper()
	s = testStore(t)
	private, _ = testLogKeys(t, logOrigin)
	first = addTestOrg(t, s, private, logOrigin, "alpha")
	client, err := NewTimestampClient([]string{hostileCalendar}, nil, testCalendar{
		submit: func([32]byte) ([]byte, error) { return pendingTree(hostileCalendar), nil },
		lookup: func([]byte) ([]byte, error) { return nil, ErrTimestampPending },
	})
	if err != nil {
		t.Fatal(err)
	}
	config = AnchorConfig{Timestamps: client, Headers: testHeaders{honestHeight: commitmentHeader(twoCalendars{digest: canon.Sum(first.Signed)}.commitment())},
		ProgressPath: filepath.Join(t.TempDir(), "progress.json"), Now: func() time.Time { return *now }}
	if err := AnchorOnce(t.Context(), s, config); !errors.Is(err, ErrTimestampPending) {
		t.Fatal(err)
	}
	return s, private, first, config
}

func proofAt(t *testing.T, s store.Store, size int64) []byte {
	t.Helper()
	var proof []byte
	if err := s.View(t.Context(), func(r store.Reader) error {
		cp, err := r.Checkpoint(size)
		proof = cp.Extras.TimestampProof
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return proof
}

func TestAnchorerSubmitsAgainWhenCalendarIsGone(t *testing.T) {
	for _, test := range []struct {
		name      string
		calendars []string
		wait      time.Duration // Until the proof counts as stuck.
	}{
		{"calendar removed from the configuration", []string{honestCalendar}, 0},
		{"calendar never completes", []string{hostileCalendar, honestCalendar}, resubmitAfter},
	} {
		t.Run(test.name, func(t *testing.T) {
			now := testTime
			s, _, first, config := stuckLog(t, &now)
			digest := canon.Sum(first.Signed)
			calendars := twoCalendars{submit: pendingTree(hostileCalendar), digest: digest}
			client, err := NewTimestampClient(test.calendars, nil, calendars)
			if err != nil {
				t.Fatal(err)
			}
			config.Timestamps = client
			if test.wait > 0 {
				now = now.Add(test.wait - time.Minute)
				before := proofAt(t, s, first.Head.Size)
				if err := AnchorOnce(t.Context(), s, config); !errors.Is(err, ErrTimestampPending) || !bytes.Equal(before, proofAt(t, s, first.Head.Size)) {
					t.Fatalf("submitted again too early: %v", err)
				}
				now = now.Add(time.Minute)
			}
			if err := AnchorOnce(t.Context(), s, config); !errors.Is(err, ErrTimestampPending) {
				t.Fatalf("resubmission: %v", err)
			}
			if err := AnchorOnce(t.Context(), s, config); err != nil {
				t.Fatalf("the new commitment did not complete the proof: %v", err)
			}
			if _, err := VerifyTimestamp(t.Context(), proofAt(t, s, first.Head.Size), digest, config.Headers); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestAnchorerGivesUpStuckCheckpoint(t *testing.T) {
	now := testTime
	s, private, first, config := stuckLog(t, &now)
	var reports []string
	config.Report = func(err error) { reports = append(reports, err.Error()) }
	second := addTestOrg(t, s, private, logOrigin, "beta")
	now = now.Add(abandonAfter - time.Minute)
	if err := AnchorOnce(t.Context(), s, config); !errors.Is(err, ErrTimestampPending) || len(proofAt(t, s, second.Head.Size)) != 0 || len(reports) != 0 {
		t.Fatalf("gave up too early: %v %q", err, reports)
	}
	now = now.Add(time.Minute)
	for range 2 {
		if err := AnchorOnce(t.Context(), s, config); !errors.Is(err, ErrTimestampPending) {
			t.Fatal(err)
		}
	}
	if len(proofAt(t, s, second.Head.Size)) == 0 || len(proofAt(t, s, first.Head.Size)) == 0 {
		t.Fatal("did not go on with the latest checkpoint, or lost the old proof")
	}
	if len(reports) != 1 || !strings.Contains(reports[0], "size 1") {
		t.Fatalf("wrong report: %q", reports)
	}
}

func TestAnchorerProgressFileProblems(t *testing.T) {
	now := testTime
	s, _, _, config := stuckLog(t, &now)
	good, err := os.ReadFile(config.ProgressPath)
	if err != nil {
		t.Fatal(err)
	}
	var reports []string
	config.Report = func(err error) { reports = append(reports, err.Error()) }
	for _, damaged := range []string{"", "{", `{"v":9}`, strings.Repeat(" ", maxProgress+1)} {
		reports = nil
		if err := os.WriteFile(config.ProgressPath, []byte(damaged), 0o600); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if err := AnchorOnce(t.Context(), s, config); !errors.Is(err, ErrTimestampPending) {
				t.Fatalf("%.10q blocks the anchorer: %v", damaged, err)
			}
		}
		if len(reports) != 1 || !strings.Contains(reports[0], config.ProgressPath) {
			t.Fatalf("%.10q: want one report with the path, got %q", damaged, reports)
		}
		if again, err := os.ReadFile(config.ProgressPath); err != nil || !bytes.Equal(again, good) {
			t.Fatalf("%.10q was not replaced: %s %v", damaged, again, err)
		}
	}

	// A file that this user cannot read may be in use by another one.
	if err := os.Remove(config.ProgressPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(config.ProgressPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := AnchorOnce(t.Context(), s, config); err == nil || errors.Is(err, ErrTimestampPending) || !strings.Contains(err.Error(), config.ProgressPath) {
		t.Fatalf("an unreadable progress file was not named: %v", err)
	}
}

func TestAnchorerIsIdleWhenLatestIsDone(t *testing.T) {
	s := testStore(t)
	private, _ := testLogKeys(t, logOrigin)
	cp := addTestOrg(t, s, private, logOrigin, "alpha")
	const height = 123
	client, err := NewTimestampClient([]string{honestCalendar}, nil, testCalendar{
		submit: func([32]byte) ([]byte, error) {
			return testAttestation(bitcoinTag, binary.AppendUvarint(nil, height)), nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	headers := &countingHeaders{headers: testHeaders{height: commitmentHeader(canon.Sum(cp.Signed))}}
	config := AnchorConfig{Timestamps: client, Headers: headers, ProgressPath: filepath.Join(t.TempDir(), "progress.json"),
		Interval: time.Minute, RetryMin: time.Second, RetryMax: time.Second, Report: func(err error) { t.Error(err) }}
	rounds, asked := 0, 0
	err = RunAnchorer(t.Context(), s, testClock(func(context.Context, time.Duration) error {
		rounds++
		switch rounds {
		case 1:
			asked = headers.lookups
		case 5:
			return context.Canceled
		}
		return nil
	}), config)
	if !errors.Is(err, context.Canceled) || asked == 0 || headers.lookups != asked {
		t.Fatalf("asked the explorer %d times, then %d: %v", asked, headers.lookups-asked, err)
	}
}

type countingHeaders struct {
	headers testHeaders
	lookups int
}

func (h *countingHeaders) Header(ctx context.Context, height uint32) (BitcoinHeader, error) {
	h.lookups++
	return h.headers.Header(ctx, height)
}
