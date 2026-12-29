package monitor

import (
	"bufio"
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
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/magrathean-uk/scopex/internal/evidence"
	"github.com/magrathean-uk/scopex/internal/store"
)

func runScopex(t *testing.T, executable string, want int, args ...string) string {
	t.Helper()
	stdout, stderr := runCommand(t, executable, want, args...)
	return stdout + stderr
}

func runCommand(t *testing.T, executable string, want int, args ...string) (stdout, stderr string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	var out, errOut bytes.Buffer
	cmd := exec.CommandContext(ctx, executable, args...)
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil && want == 0:
	case errors.As(err, &exit) && exit.ExitCode() == want:
	default:
		t.Fatalf("%s: expected exit %d, got %v: %s%s", args[0], want, err, &out, &errOut)
	}
	return out.String(), errOut.String()
}

func startWitness(t *testing.T, witness, seed, state, public string) string {
	t.Helper()
	// This process belongs to the test regardless of the readiness outcome.
	ctx, cancel := context.WithCancel(t.Context())
	cmd := exec.CommandContext(ctx, witness, "--name", "witness.example/test", "--seed-file", seed,
		"--state", state, "--listen", "127.0.0.1:0", "--log-public-key", public, "--init-state")
	stderr, err := cmd.StderrPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
	})
	ready := make(chan string, 1)
	go func() {
		scanner := bufio.NewScanner(stderr)
		if scanner.Scan() {
			ready <- scanner.Text()
		} else {
			ready <- ""
		}
		_, _ = io.Copy(io.Discard, stderr)
	}()
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	select {
	case line := <-ready:
		addr, ok := strings.CutPrefix(line, "witness listening on ")
		if !ok || addr == "" {
			t.Fatalf("witness did not start: %s", line)
		}
		return "http://" + addr
	case <-timer.C:
		t.Fatal("witness did not report readiness")
	}
	return ""
}

func attestation(tag []byte, payload []byte) []byte {
	out := append([]byte{0}, tag...)
	out = binary.AppendUvarint(out, uint64(len(payload)))
	return append(out, payload...)
}

func bitcoinAttestation(height uint32) []byte {
	return attestation([]byte{0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01}, binary.AppendUvarint(nil, uint64(height)))
}

func fakeTimestampHTTP(t *testing.T, checkpoint []byte, height uint32, dir string) (base, headerPath string) {
	t.Helper()
	digest := sha256.Sum256(checkpoint)
	header := make([]byte, 80)
	copy(header[36:68], digest[:])
	binary.LittleEndian.PutUint32(header[68:72], uint32(baseTime.Unix()))
	id := sha256.Sum256(header)
	id = sha256.Sum256(id[:])
	slices.Reverse(id[:])
	identifier := hex.EncodeToString(id[:])
	headerPath = filepath.Join(dir, "bitcoin-header.hex")
	if err := os.WriteFile(headerPath, []byte(hex.EncodeToString(header)), 0o600); err != nil {
		t.Fatal(err)
	}
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/digest":
			raw, err := io.ReadAll(io.LimitReader(req.Body, 33))
			if err != nil || req.Method != http.MethodPost || !bytes.Equal(raw, digest[:]) {
				http.Error(w, "invalid timestamp submission", http.StatusBadRequest)
				return
			}
			pending := binary.AppendUvarint(nil, uint64(len(server.URL)))
			pending = append(pending, server.URL...)
			w.Write(attestation([]byte{0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e}, pending))
		case "/timestamp/" + hex.EncodeToString(digest[:]):
			w.Write(bitcoinAttestation(height))
		case "/blocks/tip/height":
			fmt.Fprintln(w, height+100)
		case fmt.Sprintf("/block-height/%d", height):
			fmt.Fprintln(w, identifier)
		case "/block/" + identifier + "/header":
			fmt.Fprintf(w, "%x\n", header)
		default:
			http.NotFound(w, req)
		}
	}))
	t.Cleanup(server.Close)
	return server.URL, headerPath
}

func TestAnchorE2E(t *testing.T) {
	bin := os.Getenv("SCOPEX_ANCHOR_E2E_BIN")
	if bin == "" {
		t.Skip("run scripts/e2e-anchor.sh to exercise the CLI binaries")
	}
	scopex, witness := filepath.Join(bin, "scopex"), filepath.Join(bin, "scopex-witness")
	// The witness checks checkpoints and never interprets a grant's business hours.
	archive, err := os.ReadFile("../grant/zoneinfo.zip")
	if err != nil {
		t.Fatal(err)
	}
	executable, err := os.ReadFile(witness)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(executable, archive) {
		t.Error("scopex-witness embeds the grant time zone archive")
	}
	log, db := openTestLog(t)
	private, public := logKeys(t)
	key, signer := addInitialLog(t, log, private)
	var active atomic.Pointer[store.SQLite]
	active.Store(log)
	api := httptest.NewServer(publicLog(active.Load, public, nil))
	defer api.Close()
	dir := t.TempDir()
	state, seed := filepath.Join(dir, "witness.sqlite"), filepath.Join(dir, "witness.seed")
	witnessKey := strings.TrimSpace(runScopex(t, witness, 0, "keygen", "--name", "witness.example/test", "--seed-file", seed))
	witnessURL := startWitness(t, witness, seed, state, public)
	cosign := []string{"anchor", "witness", "--db", db, "--witness", witnessURL + "=" + witnessKey}
	runScopex(t, scopex, 0, cosign...)

	watch := []string{"monitor", "follow", "--server", api.URL, "--domain", "alpha.example.test",
		"--log-public-key", public, "--witness-key", witnessKey, "--once", "--state", filepath.Join(dir, "monitor.json")}
	out, status := runCommand(t, scopex, 0, watch...)
	if !strings.Contains(out, "0 org.register alpha alpha.example.test - "+baseTime.Format(time.RFC3339)+"\n") || !strings.Contains(out, "key.add alpha signer") || strings.Count(out, "\n") != 2 {
		t.Fatalf("initial monitor output: %q", out)
	}
	if !strings.Contains(status, "on trust") || !strings.Contains(status, "verified size 4") || !strings.Contains(status, "organisation alpha") {
		t.Fatalf("initial monitor status: %q", status)
	}
	unknown := []string{"monitor", "follow", "--server", api.URL, "--domain", "absent.example.test",
		"--log-public-key", public, "--once", "--state", filepath.Join(dir, "unknown.json")}
	if out, status := runCommand(t, scopex, 3, unknown...); out != "" || !strings.Contains(status, "no registration found for this selector") ||
		!strings.Contains(status, "witnesses are not checked") {
		t.Fatalf("monitor without a match: %q %q", out, status)
	}
	g := issueTestGrant(t, log, private, key, signer)
	revokeTestGrantAndKey(t, log, private, key, signer, g)
	runScopex(t, scopex, 0, cosign...)
	rollbackSignature := append(slices.Clone(cosign), "--size", "4")
	runScopex(t, scopex, 2, rollbackSignature...)

	latestCheckpoint := func() (latest store.Checkpoint) {
		if err := log.View(t.Context(), func(r store.Reader) error {
			var err error
			latest, err = r.LatestCheckpoint()
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return latest
	}
	latest := latestCheckpoint()
	const height = 102030
	timestampURL, headerPath := fakeTimestampHTTP(t, latest.Signed, height, dir)
	stamp := []string{"anchor", "timestamp", "--json", "--db", db, "--calendar", timestampURL, "--explorer", timestampURL}
	if out := runScopex(t, scopex, 0, stamp...); !strings.Contains(out, `"status":"pending"`) {
		t.Fatalf("initial timestamp was not pending: %q", out)
	}
	// The block of the fake explorer cost no work, so its proof is not stored.
	if out := runScopex(t, scopex, 2, stamp...); !strings.Contains(out, "proof of work") {
		t.Fatalf("an invented block was not refused: %q", out)
	}
	// No test can mine a block. Store the proof that a real one would lead to.
	latest = latestCheckpoint()
	digest := sha256.Sum256(latest.Signed)
	pending := latest.Extras.TimestampProof
	start := bytes.Index(pending, digest[:])
	if start < 0 {
		t.Fatal("no pending proof was stored")
	}
	latest.Extras.TimestampProof = append(pending[:start+len(digest):start+len(digest)], bitcoinAttestation(height)...)
	if err := log.Update(t.Context(), func(w store.Writer) error { return w.SaveCheckpoint(latest.Signed, latest.Extras) }); err != nil {
		t.Fatal(err)
	}

	b, err := evidence.Build(t.Context(), log, g.GrantID)
	if err != nil {
		t.Fatal(err)
	}
	data, err := b.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	bundlePath := filepath.Join(dir, "bundle.json")
	if err := os.WriteFile(bundlePath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	verify := []string{"anchor", "verify", "--bundle", bundlePath, "--log-public-key", public, "--witness-key", witnessKey,
		"--header", headerPath, "--height", strconv.Itoa(height)}
	if out := runScopex(t, scopex, 0, verify...); !strings.Contains(out, "Bitcoin timestamp verified") {
		t.Fatalf("anchored bundle did not verify offline: %q", out)
	}
	for _, want := range []string{"log signature: verified", "witnesses: 1 verified", "delay -2m0s", "grant: not checked"} {
		if out := runScopex(t, scopex, 0, verify...); !strings.Contains(out, want) {
			t.Fatalf("anchor verify does not report %q: %q", want, out)
		}
	}
	// The same commitment in blocks whose times do not fit the checkpoint.
	header, err := os.ReadFile(headerPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, block := range []struct {
		offset time.Duration
		want   int
	}{{30 * time.Minute, 0}, {3 * time.Hour, 1}, {-3 * time.Hour, 1}} {
		raw, err := hex.DecodeString(string(header))
		if err != nil {
			t.Fatal(err)
		}
		binary.LittleEndian.PutUint32(raw[68:72], uint32(baseTime.Add(block.offset).Unix()))
		path := filepath.Join(dir, "other-header.hex")
		if err := os.WriteFile(path, []byte(hex.EncodeToString(raw)), 0o600); err != nil {
			t.Fatal(err)
		}
		runScopex(t, scopex, block.want, "anchor", "verify", "--bundle", bundlePath, "--log-public-key", public,
			"--header", path, "--height", strconv.Itoa(height), "--max-delay", "1h")
	}
	verify[len(verify)-1] = strconv.Itoa(height + 1)
	runScopex(t, scopex, 2, verify...)

	out, _ = runCommand(t, scopex, 0, watch...)
	if strings.Count(out, "\n") != 3 {
		t.Fatalf("monitor emitted wrong number of new events: %q", out)
	}
	for _, want := range []string{"grant.issue alpha", "grant.revoke alpha", "key.revoke alpha signer"} {
		if !strings.Contains(out, want) {
			t.Fatalf("monitor omitted %q from %q", want, out)
		}
	}
	if out, _ := runCommand(t, scopex, 0, watch...); out != "" {
		t.Fatalf("monitor replayed acknowledged events: %q", out)
	}
	oldLog, _ := openTestLog(t)
	addInitialLog(t, oldLog, private)
	active.Store(oldLog)
	if out := runScopex(t, scopex, 1, watch...); !strings.Contains(out, "INCONSISTENT LOG") {
		t.Fatalf("missing loud rollback alert: %q", out)
	}
}
