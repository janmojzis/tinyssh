/*
20260908
Jan Mojzis
Public domain.
*/

#include <signal.h>
#include "sig.h"

static void handler(int sig) { (void) sig; }

int main(void) {
    struct sigaction sa;
    sigset_t ss;

    sig_catch(SIGUSR1, handler);
    if (sigaction(SIGUSR1, (struct sigaction *) 0, &sa) == -1) return 111;
    if (sa.sa_handler != handler) return 111;
#ifdef SA_RESTART
    if (sa.sa_flags & SA_RESTART) return 111;
#endif
    if (raise(SIGUSR1) != 0) return 111;
    if (raise(SIGUSR1) != 0) return 111;

    /* sig_reset: default actions and an empty signal mask */
    sig_ignore(SIGUSR1);
    sig_catch(SIGUSR2, handler);
    sigemptyset(&ss);
    sigaddset(&ss, SIGUSR2);
    if (sigprocmask(SIG_BLOCK, &ss, (sigset_t *) 0) == -1) return 111;
    sig_reset();
    if (sigaction(SIGUSR1, (struct sigaction *) 0, &sa) == -1) return 111;
    if (sa.sa_handler != SIG_DFL) return 111;
    if (sigaction(SIGUSR2, (struct sigaction *) 0, &sa) == -1) return 111;
    if (sa.sa_handler != SIG_DFL) return 111;
    if (sigprocmask(SIG_BLOCK, (sigset_t *) 0, &ss) == -1) return 111;
    if (sigismember(&ss, SIGUSR2)) return 111;
    return 0;
}
