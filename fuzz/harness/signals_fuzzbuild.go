//go:build fuzzbuild

package harness

/*
#include <signal.h>
#include <stddef.h>

// libFuzzer installs its handlers (the SIGALRM unit-timeout timer, SIGABRT, SIGSEGV, ...) with
// SA_SIGINFO only. In this c-archive the Go runtime does not own SIGALRM, so the timer signal lands on
// whichever thread is running the fuzz goroutine and, without SA_ONSTACK, the handler frame (a signal
// frame of several KB plus libFuzzer's C++ frames) is pushed onto that goroutine's small stack, below
// its guard, over whatever heap memory sits there. The Go documentation requires SA_ONSTACK of any
// non-Go handler for this reason. Called once, after libFuzzer has installed its handlers (the
// first input is only run once they are in place).
static void scopex_signals_onstack(void) {
	static const int sigs[] = {SIGALRM, SIGABRT, SIGBUS, SIGFPE, SIGILL, SIGINT, SIGSEGV, SIGTERM, SIGXFSZ, SIGUSR1, SIGUSR2};
	for (size_t i = 0; i < sizeof sigs / sizeof sigs[0]; i++) {
		struct sigaction sa;
		if (sigaction(sigs[i], NULL, &sa) != 0) continue;
		if (!(sa.sa_flags & SA_SIGINFO) && (sa.sa_handler == SIG_DFL || sa.sa_handler == SIG_IGN)) continue;
		if (sa.sa_flags & SA_ONSTACK) continue;
		sa.sa_flags |= SA_ONSTACK;
		sigaction(sigs[i], &sa, NULL);
	}
}
*/
import "C"

import "sync"

var signalStacks sync.Once

// ensureSignalStacks makes every libFuzzer signal handler run on the thread's alternate signal
// stack (the Go runtime gives each thread that runs Go code one).
func ensureSignalStacks() { signalStacks.Do(func() { C.scopex_signals_onstack() }) }
