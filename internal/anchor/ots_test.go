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
	"testing/synctest"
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
	deep := digest
	for range maxProofDepth + 1 {
		tooDeep = append(tooDeep, otsSHA256)
		deep = sha256.Sum256(deep[:])
	}
	long := bytes.Repeat([]byte{'A'}, maxOperationData)
	// Each header holds what a parser without the check would compute, so that the
	// check alone refuses the proof and not a Merkle root that does not match.
	for _, test := range []struct {
		name       string
		operations []byte
		root       [32]byte
	}{
		{"too deep", tooDeep, deep},
		{"noncanonical varuint", []byte{otsAppend, 0x81, 0, 'A', otsSHA256}, sha256.Sum256(append(bytes.Clone(digest[:]), 'A'))},
		{"empty operand", []byte{otsAppend, 0}, digest},
		// Without the second marker these are two attestations of the digest.
		{"repeated fork marker", append([]byte{otsFork, otsFork}, testAttestation(bitcoinTag, binary.AppendUvarint(nil, height+1))...), digest},
		// The bytes are not there, so no parser computes anything from them.
		{"operand past the end", []byte{otsAppend, 0xff, 0xff, 0x7f}, digest},
		{"message past the limit", slices.Concat(binary.AppendUvarint([]byte{otsAppend}, maxOperationData), long, []byte{otsSHA256}),
			sha256.Sum256(slices.Concat(digest[:], long))},
	} {
		block := testHeaders{height: commitmentHeader(test.root)}
		if _, err := VerifyTimestamp(t.Context(), proof(test.operations), digest, block); err == nil {
			t.Errorf("%s: malformed operations verified", test.name)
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
	submission, err := client.Submit(t.Context(), digest, headers)
	if err != nil {
		t.Fatal(err)
	}
	proof := submission.Proof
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
			submission, err := client.Submit(t.Context(), digest, headers)
			if err != nil {
				t.Fatal(err)
			}
			proof, _, err := client.Upgrade(t.Context(), submission.Proof, digest, headers)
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

	// A calendar that still waits must not hide that another one is down. The proof
	// names the one that is down first, so it is also the first to be looked up.
	const down, waiting = "https://down.example.test", "https://waiting.example.test"
	lookups := 0
	client, err = NewTimestampClient([]string{down, waiting}, nil, testCalendar{
		submit: func([32]byte) ([]byte, error) {
			return slices.Concat([]byte{otsFork}, pendingTree(down), pendingTree(waiting)), nil
		},
		lookup: func([]byte) ([]byte, error) {
			if lookups++; lookups == 1 {
				return nil, errors.New("calendar returned HTTP 503")
			}
			return nil, ErrTimestampPending
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	submission, err := client.Submit(t.Context(), digest, testHeaders{})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = client.Upgrade(t.Context(), submission.Proof, digest, testHeaders{})
	if lookups != 2 || !errors.Is(err, ErrTimestampPending) || !errors.Is(err, ErrCalendar) || !strings.Contains(err.Error(), "HTTP 503") {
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

func bitcoinAt(height uint32) []byte {
	return testAttestation(bitcoinTag, binary.AppendUvarint(nil, uint64(height)))
}

// A proof that was verified and stored stays, whatever a later check says, and that
// check never passes for a new confirmation.
func TestStoredBitcoinPathSurvivesLaterChecks(t *testing.T) {
	const height = 123
	unconfirmed := headerFunc(func(uint32) (BitcoinHeader, error) {
		return BitcoinHeader{}, fmt.Errorf("%w: 1 of 6 confirmations", ErrTimestampPending)
	})
	for _, test := range []struct {
		name     string
		headers  HeaderSource
		want     error
		resubmit time.Duration // Until the digest is submitted again. Negative: no submission is tested.
	}{
		{"explorer is down", testHeaders{}, ErrHeaderSource, resubmitAfter},
		{"too few confirmations", unconfirmed, ErrTimestampPending, -1},
		{"explorer shows another block", testHeaders{height: commitmentHeader(sha256.Sum256(nil))}, ErrTimestampPending, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := testStore(t)
			private, _ := testLogKeys(t, logOrigin)
			cp := addTestOrg(t, s, private, logOrigin, "alpha")
			digest := canon.Sum(cp.Signed)
			reply, submissions := bitcoinAt(height), 0
			client, err := NewTimestampClient([]string{honestCalendar}, nil, testCalendar{
				submit: func([32]byte) ([]byte, error) { submissions++; return reply, nil },
				lookup: func([]byte) ([]byte, error) { return nil, ErrTimestampPending },
			})
			if err != nil {
				t.Fatal(err)
			}
			now := testTime
			var reports []error
			good := testHeaders{height: commitmentHeader(digest)}
			config := AnchorConfig{Timestamps: client, Headers: good, ProgressPath: filepath.Join(t.TempDir(), "progress.json"),
				Now: func() time.Time { return now }, Report: func(err error) { reports = append(reports, err) }}
			if err := AnchorOnce(t.Context(), s, config); err != nil {
				t.Fatal(err)
			}
			stored := proofAt(t, s, cp.Head.Size)

			config.Headers, reply, submissions = test.headers, pendingTree(honestCalendar), 0
			if test.resubmit != 0 {
				if err := AnchorOnce(t.Context(), s, config); !errors.Is(err, test.want) {
					t.Fatalf("wrong outcome: %v", err)
				}
				if !bytes.Equal(proofAt(t, s, cp.Head.Size), stored) || submissions != 0 {
					t.Fatalf("the check changed the stored proof, after %d submissions", submissions)
				}
			}
			if test.resubmit >= 0 {
				now = now.Add(test.resubmit)
				if err := AnchorOnce(t.Context(), s, config); !errors.Is(err, ErrTimestampPending) || submissions != 1 {
					t.Fatalf("the earlier path passed for a new confirmation, after %d submissions: %v", submissions, err)
				}
				if len(reports) != 1 || errors.Is(reports[0], ErrTimestampPending) || errors.Is(test.want, ErrHeaderSource) && !errors.Is(reports[0], ErrHeaderSource) {
					t.Fatalf("the failed check was not reported: %v", reports)
				}
			}
			if _, err := VerifyTimestamp(t.Context(), proofAt(t, s, cp.Head.Size), digest, good); err != nil {
				t.Fatalf("the verified path is lost: %v", err)
			}
			config.Headers = good
			if err := AnchorOnce(t.Context(), s, config); err != nil {
				t.Fatalf("the path is not confirmed again: %v", err)
			}
		})
	}
}

type headerFunc func(uint32) (BitcoinHeader, error)

func (f headerFunc) Header(_ context.Context, height uint32) (BitcoinHeader, error) { return f(height) }

func TestUpgradeKeepsEarlierBitcoinPathBesideNewOne(t *testing.T) {
	digest := sha256.Sum256([]byte("checkpoint"))
	calendars := twoCalendars{digest: digest}
	client, err := NewTimestampClient([]string{honestCalendar}, nil, calendars)
	if err != nil {
		t.Fatal(err)
	}
	const earlier = honestHeight - 1
	pending, _ := calendars.Submit(t.Context(), honestCalendar, digest)
	old := slices.Concat([]byte(detachedHeader), digest[:], []byte{otsFork}, bitcoinAt(earlier), pending)
	// The header of the earlier block is not to be had, that of the new one is.
	newHeaders := testHeaders{honestHeight: commitmentHeader(calendars.commitment())}
	proof, attestation, err := client.Upgrade(t.Context(), old, digest, newHeaders)
	if err != nil || attestation.Height != honestHeight {
		t.Fatalf("wrong confirmation: %+v %v", attestation, err)
	}
	for _, headers := range []testHeaders{newHeaders, {earlier: commitmentHeader(digest)}} {
		if _, err := VerifyTimestamp(t.Context(), proof, digest, headers); err != nil {
			t.Errorf("a path is lost: %v", err)
		}
	}

	// With more earlier blocks than a reader looks up, the new one still has to be found.
	old = slices.Concat([]byte(detachedHeader), digest[:])
	for i := range uint32(maxHeaderLookups) {
		old = slices.Concat(old, []byte{otsFork}, bitcoinAt(earlier-i))
	}
	proof, _, err = client.Upgrade(t.Context(), append(old, pending...), digest, headerFunc(func(height uint32) (BitcoinHeader, error) {
		return newHeaders.Header(t.Context(), height)
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyTimestamp(t.Context(), proof, digest, newHeaders); err != nil {
		t.Errorf("a reader does not get to the confirmed block: %v", err)
	}
}

type calendarFunc func(base string) ([]byte, error)

func (f calendarFunc) Submit(_ context.Context, base string, _ [32]byte) ([]byte, error) {
	return f(base)
}

func (f calendarFunc) Lookup(context.Context, string, []byte) ([]byte, error) {
	return nil, ErrTimestampPending
}

func TestSubmissionReportsFailedCalendars(t *testing.T) {
	const height = 123
	other := func(raw []byte, err error) func() ([]byte, error) {
		return func() ([]byte, error) { return raw, err }
	}
	for _, test := range []struct {
		name  string
		other func() ([]byte, error)
		class error // Of the failure. Nil: none.
		text  string
	}{
		{"no failure", other(pendingTree(hostileCalendar), nil), nil, ""},
		{"refused", other(nil, errors.New("calendar returned HTTP 503")), ErrCalendar, "HTTP 503"},
		{"too slow", func() ([]byte, error) { time.Sleep(2 * requestTimeout); return pendingTree(hostileCalendar), nil }, ErrCalendar, "no answer in time"},
		{"unreadable", other([]byte("<html>"), nil), ErrCalendar, "unsupported OpenTimestamps"},
		{"too large", other(make([]byte, maxCalendarReply+1), nil), ErrCalendar, "size limit"},
		{"explorer cannot check its block", other(bitcoinAt(height+1), nil), ErrHeaderSource, "header lookup failed"},
	} {
		for _, confirmed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, confirmed %v", test.name, confirmed), func(t *testing.T) {
				s := testStore(t)
				private, _ := testLogKeys(t, logOrigin)
				digest := canon.Sum(addTestOrg(t, s, private, logOrigin, "alpha").Signed)
				client, err := NewTimestampClient([]string{honestCalendar, hostileCalendar}, nil, calendarFunc(func(base string) ([]byte, error) {
					switch {
					case base == hostileCalendar:
						return test.other()
					case confirmed:
						return bitcoinAt(height), nil
					}
					return pendingTree(honestCalendar), nil
				}))
				if err != nil {
					t.Fatal(err)
				}
				var reports []error
				config := AnchorConfig{Timestamps: client, Headers: testHeaders{height: commitmentHeader(digest)},
					ProgressPath: filepath.Join(t.TempDir(), "progress.json"), Report: func(err error) { reports = append(reports, err) }}
				var submission Submission
				synctest.Test(t, func(t *testing.T) {
					submission, err = client.Submit(t.Context(), digest, config.Headers)
					time.Sleep(2 * requestTimeout) // Until the slow calendar has ended too.
				})
				if err != nil || submission.Confirmed != confirmed {
					t.Fatalf("wrong result: %+v %v", submission, err)
				}
				if test.class == nil {
					if len(submission.Failures) != 0 {
						t.Fatalf("invented failures: %v", submission.Failures)
					}
					return
				}
				if len(submission.Failures) != 1 || !errors.Is(submission.Failures[0], test.class) ||
					!strings.Contains(submission.Failures[0].Error(), "calendar 2: ") || !strings.Contains(submission.Failures[0].Error(), test.text) {
					t.Fatalf("wrong failures: %v", submission.Failures)
				}
				if test.name == "too slow" {
					return // The store does not work with the test's clock.
				}
				if err := AnchorOnce(t.Context(), s, config); confirmed && err != nil || !confirmed && !errors.Is(err, ErrTimestampPending) {
					t.Fatalf("wrong outcome: %v", err)
				}
				if len(reports) != 1 || reports[0].Error() != submission.Failures[0].Error() {
					t.Fatalf("the anchorer did not report the failure once: %v", reports)
				}
			})
		}
	}

	client, err := NewTimestampClient([]string{honestCalendar, hostileCalendar}, nil, calendarFunc(func(string) ([]byte, error) {
		return nil, errors.New("calendar returned HTTP 503")
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Submit(t.Context(), sha256.Sum256(nil), testHeaders{}); !errors.Is(err, ErrCalendar) || errors.Is(err, ErrTimestampPending) ||
		!strings.Contains(err.Error(), "calendar 1: ") || !strings.Contains(err.Error(), "calendar 2: ") {
		t.Fatalf("a submission that failed everywhere does not say so: %v", err)
	}
}

// If the record of a completed checkpoint cannot be cleared, the anchorer says so
// and tries again, also while there is no newer checkpoint.
func TestAnchorerRetriesClearingProgress(t *testing.T) {
	s := testStore(t)
	private, _ := testLogKeys(t, logOrigin)
	cp := addTestOrg(t, s, private, logOrigin, "alpha")
	const height = 123
	folder := filepath.Join(t.TempDir(), "state")
	away := folder + ".away"
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	good := testHeaders{height: commitmentHeader(canon.Sum(cp.Signed))}
	lookups, moved := 0, false
	client, err := NewTimestampClient([]string{honestCalendar}, nil, testCalendar{
		submit: func([32]byte) ([]byte, error) { return pendingTree(honestCalendar), nil },
		lookup: func([]byte) ([]byte, error) { lookups++; return bitcoinAt(height), nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	var reports []error
	config := AnchorConfig{Timestamps: client, ProgressPath: filepath.Join(folder, "progress.json"),
		// The header lookup is the last step before the record is cleared.
		Headers: headerFunc(func(at uint32) (BitcoinHeader, error) {
			if !moved {
				moved = true
				if err := os.Rename(folder, away); err != nil {
					t.Error(err)
				}
			}
			return good.Header(t.Context(), at)
		}),
		Interval: time.Minute, RetryMin: time.Second, RetryMax: time.Second, Report: func(err error) { reports = append(reports, err) }}
	var delays []time.Duration
	err = RunAnchorer(t.Context(), s, testClock(func(_ context.Context, delay time.Duration) error {
		delays = append(delays, delay)
		switch len(delays) {
		case 3:
			if err := os.Rename(away, folder); err != nil {
				t.Error(err)
			}
		case 5:
			return context.Canceled
		}
		return nil
	}), config)
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	// Pending, stored but not cleared, still not cleared, cleared, idle.
	if want := []time.Duration{time.Second, time.Second, time.Second, time.Minute, time.Minute}; !slices.Equal(delays, want) {
		t.Fatalf("wrong delays: %v", delays)
	}
	if len(reports) != 3 || !errors.Is(reports[0], ErrTimestampPending) {
		t.Fatalf("wrong reports: %v", reports)
	}
	for _, err := range reports[1:] {
		if !strings.Contains(err.Error(), "verified and stored") || !strings.Contains(err.Error(), config.ProgressPath) {
			t.Fatalf("the report does not say what is left to do: %v", err)
		}
	}
	if raw, err := os.ReadFile(config.ProgressPath); err != nil || string(raw) != "null\n" || lookups != 1 {
		t.Fatalf("the record was not cleared, or the work was repeated %d times: %q %v", lookups, raw, err)
	}
	if _, err := VerifyTimestamp(t.Context(), proofAt(t, s, cp.Head.Size), canon.Sum(cp.Signed), good); err != nil {
		t.Fatal(err)
	}
}

// If the old and the new proof are too large together, pending commitments give way
// before a verified path does, and only a new confirmation may replace that.
func TestResubmissionBesideLargeStoredProof(t *testing.T) {
	const earlier, height = honestHeight - 1, honestHeight
	digest := sha256.Sum256([]byte("checkpoint"))
	// long is a path of n steps with about 4 KiB each, and the digest it leads to.
	long := func(n int, fill byte) (path []byte, end [32]byte) {
		end = digest
		data := bytes.Repeat([]byte{fill}, 4000)
		for range n {
			path = append(appendVarBytes(append(path, otsAppend), data), otsSHA256)
			end = sha256.Sum256(append(bytes.Clone(end[:]), data...))
		}
		return path, end
	}
	large, largeEnd := long(64, 'a') // Nearly a whole proof.
	reply, replyEnd := long(3, 'b')  // Nearly the share of one calendar.
	pending, confirmed := pendingTree(honestCalendar), bitcoinAt(height)
	headers := testHeaders{height: commitmentHeader(replyEnd)}
	for _, test := range []struct {
		name       string
		old, reply []byte
		earlier    [32]byte // What the earlier block commits to.
		kept       bool     // The earlier path is in the result.
		fails      bool
	}{
		{"large pending commitments give way", slices.Concat([]byte{otsFork}, bitcoinAt(earlier), large, pending), pending, digest, true, false},
		{"a large path stays instead of pending commitments", slices.Concat(large, bitcoinAt(earlier)), pending, largeEnd, false, true},
		{"a new confirmation replaces a large path", slices.Concat(large, bitcoinAt(earlier)), confirmed, largeEnd, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			old := slices.Concat([]byte(detachedHeader), digest[:], test.old)
			earlierHeader := testHeaders{earlier: commitmentHeader(test.earlier)}
			if _, err := VerifyTimestamp(t.Context(), old, digest, earlierHeader); err != nil {
				t.Fatalf("the stored proof must be valid: %v", err)
			}
			client, err := NewTimestampClient([]string{honestCalendar}, nil, calendarFunc(func(string) ([]byte, error) {
				return slices.Concat(reply, test.reply), nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			result, err := client.Resubmit(t.Context(), old, digest, headers)
			if test.fails {
				if err == nil || errors.Is(err, ErrTimestampPending) || len(result.Proof) != 0 {
					t.Fatalf("the verified path would be replaced: %v", err)
				}
				return
			}
			if err != nil || result.Confirmed != bytes.Equal(test.reply, confirmed) {
				t.Fatalf("wrong result: confirmed %v, %v", result.Confirmed, err)
			}
			if _, err := VerifyTimestamp(t.Context(), result.Proof, digest, earlierHeader); (err == nil) != test.kept {
				t.Errorf("the earlier path: %v", err)
			}
			if _, err := VerifyTimestamp(t.Context(), result.Proof, digest, headers); (err == nil) != result.Confirmed {
				t.Errorf("the new path: %v", err)
			}
			if !bytes.Contains(result.Proof, reply) {
				t.Error("the new commitments are missing")
			}
		})
	}
}

func TestResubmissionKeepsFreshConfirmationReachable(t *testing.T) {
	digest, tree, height, header := realBlock(t)
	// Both proofs share this branch. The fresh reply also has the published
	// confirmed path after it; stored records merge into the shared branch.
	arg := []byte("earlier commitments")
	branch := appendVarBytes([]byte{otsAppend}, arg)
	branch = append(branch, otsSHA256)
	commitment := sha256.Sum256(append(bytes.Clone(digest[:]), arg...))
	for _, test := range []struct {
		name      string
		count     int
		confirmed bool
		keepOld   bool
	}{
		{"fresh path within the budget", maxHeaderLookups - 1, true, true},
		{"fresh path beyond the budget", maxHeaderLookups, true, false},
		{"pending reply keeps earlier evidence", maxHeaderLookups, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var records []byte
			for i := range test.count {
				if i != test.count-1 {
					records = append(records, otsFork)
				}
				records = append(records, bitcoinAt(uint32(1000+i))...)
			}
			old := slices.Concat([]byte(detachedHeader), digest[:], branch, records)
			oldHeaders := testHeaders{1000: commitmentHeader(commitment)}
			reply := slices.Concat(branch, pendingTree(honestCalendar))
			if test.confirmed {
				reply = slices.Concat([]byte{otsFork}, reply, tree)
			} else {
				// The earlier confirmation precedes the branch that the new
				// pending reply shares with the old proof.
				old = slices.Concat([]byte(detachedHeader), digest[:], []byte{otsFork}, tree, branch, records)
				oldHeaders = testHeaders{height: header}
			}
			client, err := NewTimestampClient([]string{honestCalendar}, nil, calendarFunc(func(string) ([]byte, error) {
				return reply, nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			headers := &countingHeaders{headers: testHeaders{height: header}}
			result, err := client.Resubmit(t.Context(), old, digest, headers)
			if err != nil || result.Confirmed != test.confirmed {
				t.Fatalf("wrong result: confirmed %v, %v", result.Confirmed, err)
			}
			wantLookups := 0
			if test.confirmed {
				wantLookups = 1
			}
			if headers.lookups != wantLookups {
				t.Errorf("unexpected header lookups: %d", headers.lookups)
			}
			_, oldErr := VerifyTimestamp(t.Context(), result.Proof, digest, oldHeaders)
			if (oldErr == nil) != test.keepOld {
				t.Errorf("earlier evidence: %v", oldErr)
			}
			if test.confirmed {
				if _, err := VerifyTimestamp(t.Context(), result.Proof, digest, testHeaders{height: header}); err != nil {
					t.Errorf("fresh confirmation is unreachable: %v", err)
				}
			}
		})
	}
}
