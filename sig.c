#include <signal.h>
#include "sig.h"

void sig_catch(int sig, void (*handler)(int)) {
    struct sigaction sa = {0};
    sa.sa_handler = handler;
    sa.sa_flags = 0;
    sigemptyset(&sa.sa_mask);
    sigaction(sig, &sa, (struct sigaction *) 0);
}

/* NSIG is not defined by POSIX */
#ifndef NSIG
#define NSIG 65
#endif

/*
The 'sig_reset' function sets the signals below NSIG to the default action
and unblocks all signals. A higher signal (e.g. a realtime signal on
FreeBSD, where NSIG is 32) is left as is.
*/
void sig_reset(void) {

    sigset_t ss;
    int i;

    for (i = 1; i < NSIG; ++i) sig_uncatch(i);
    sigemptyset(&ss);
    sigprocmask(SIG_SETMASK, &ss, (sigset_t *) 0);
}
