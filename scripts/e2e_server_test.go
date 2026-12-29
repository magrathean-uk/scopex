// Package scripts_test runs the scripts of this folder with stubbed answers.
package scripts_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The curl stub records each address. It answers for the timestamped checkpoint
// and, once that was asked for, for readiness, which is then the restart. Such
// an answer is CODE for the first FAILS attempts and 200 after them. All other
// requests go to the servers that the script starts on the loopback interface.
const serverCurlStub = `#!/usr/bin/env bash
set -eu
url="${!#}"
printf '%s\n' "$url" >>"$STUB_STATE/requests"
case "$url" in
    http://localhost/v1/log/checkpoints/timestamped)
        name=timestamp code="$TIMESTAMP_CODE" fails="$TIMESTAMP_FAILS" answer="$TIMESTAMP_ANSWER" ;;
    http://localhost/readyz)
        [[ -e "$STUB_STATE/timestamp" ]] || PATH="$REAL_PATH" exec curl "$@"
        name=restart code=503 fails="$RESTART_FAILS" answer='{}' ;;
    *) PATH="$REAL_PATH" exec curl "$@" ;;
esac
printf x >>"$STUB_STATE/$name"
attempts="$(wc -c <"$STUB_STATE/$name")"
if ((attempts > fails)); then code=200; else answer='{}'; fi
while (($#)); do
    if [[ "$1" == -o ]]; then printf '%s' "$answer" >"$2"; fi
    shift
done
printf '%s' "$code"
: >"$STUB_STATE/skip-sleep"
`

// The sleep stub returns at once after an answer from the curl stub.
const serverSleepStub = `#!/usr/bin/env bash
if [[ -e "$STUB_STATE/skip-sleep" ]]; then rm -- "$STUB_STATE/skip-sleep"; exit 0; fi
PATH="$REAL_PATH" exec sleep "$@"
`

func TestServerWorkflowPolling(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the whole server workflow")
	}
	for _, tool := range []string{"bash", "curl", "jq"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("the workflow needs %s", tool)
		}
	}
	const (
		passed    = "Scopex server workflow passed."
		complete  = `{"timestamp_proof":"synthetic"}`
		afterPoll = "http://localhost/v1/verify/nonce"
	)
	for name, test := range map[string]struct {
		code, fails, answer, restartFails string
		timestamps, restarts              int
		message                           string // the reported failure, or empty if the workflow passes
	}{
		"timestamp always 404": {"404", "1000", complete, "0", 100, 0, "No timestamped checkpoint after 100 attempts, last HTTP 404"},
		"timestamp always 503": {"503", "1000", complete, "0", 100, 0, "No timestamped checkpoint after 100 attempts, last HTTP 503"},
		"timestamp incomplete": {"404", "0", `{"size":1}`, "0", 1, 0, "Scopex server workflow failed at line "},
		"restart always 503":   {"404", "0", complete, "1000", 1, 200, "scopexd was not ready after 200 attempts, last HTTP 503"},
		"last attempts answer": {"404", "99", complete, "199", 100, 200, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			stubs, state, tmp := t.TempDir(), t.TempDir(), t.TempDir()
			for name, script := range map[string]string{"curl": serverCurlStub, "sleep": serverSleepStub} {
				if err := os.WriteFile(filepath.Join(stubs, name), []byte(script), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("bash", "e2e-server.sh")
			cmd.Env = append(os.Environ(),
				"PATH="+stubs+string(os.PathListSeparator)+os.Getenv("PATH"), "REAL_PATH="+os.Getenv("PATH"),
				"TMPDIR="+tmp, "STUB_STATE="+state, "TIMESTAMP_CODE="+test.code, "TIMESTAMP_FAILS="+test.fails,
				"TIMESTAMP_ANSWER="+test.answer, "RESTART_FAILS="+test.restartFails)
			raw, err := cmd.CombinedOutput()
			out := string(raw)
			if test.message == "" {
				if err != nil || !strings.Contains(out, passed) {
					t.Errorf("the workflow failed: %v\n%s", err, out)
				}
			} else if err == nil || !strings.Contains(out, test.message) || strings.Contains(out, passed) {
				t.Errorf("error %v, want the message %q:\n%s", err, test.message, out)
			}
			for name, want := range map[string]int{"timestamp": test.timestamps, "restart": test.restarts} {
				if data, _ := os.ReadFile(filepath.Join(state, name)); len(data) != want {
					t.Errorf("%s was asked for %d times, want %d", name, len(data), want)
				}
			}
			requests, err := os.ReadFile(filepath.Join(state, "requests"))
			if err != nil {
				t.Fatal(err)
			}
			// A step after the timestamp runs only if that poll was complete.
			if got, want := strings.Contains(string(requests), afterPoll+"\n"), test.message == "" || test.restarts > 0; got != want {
				t.Errorf("the step after the timestamp ran: %v, want %v", got, want)
			}
			if left, err := os.ReadDir(tmp); err != nil || len(left) != 0 {
				t.Errorf("the workflow left files behind: %v %v", left, err)
			}
		})
	}
}
