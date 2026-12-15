/*
20140124
20241209 - reformated using clang-format
Jan Mojzis
Public domain.

The 'channel' library is used to handle data from/to SSH channel (rfc4254).
*/

#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <termios.h>
#include <sys/ioctl.h>
#include <paths.h>
extern char *ptsname(int);
#include "sig.h"
#include "byte.h"
#include "bug.h"
#include "newenv.h"
#include "e.h"
#include "purge.h"
#include "iptostr.h"
#include "porttostr.h"
#include "buf.h"
#include "str.h"
#include "logsys.h"
#include "loginshell.h"
#include "trymlock.h"
#include "limit.h"
#include "channel.h"

/*
1. channel not open:    maxpacket == 0, pid == 0
2. channel open:        maxpacket != 0, pid == 0
3. child executed:      maxpacket != 0, pid > 0, fd[01] != -1
4. child eof:           maxpacket != 0, pid > 0, fd[12] == -1
5. child died:          maxpacket != 0, pid == -1
*/

struct channel channel = {0};

/*
The 'channel_open' function opens the channel.
It sets 'localwindow' and maxpacket, values obtained from
from SSH_MSG_CHANNEL_OPEN message.
Function also sets environment variables PATH, SSH_CONNECTION and MAIL.
Connection information is obtained once, when the connection starts
(see main_tinysshd.c); the peer may already be gone at this point.
*/
int channel_open(const struct account *account, crypto_uint32 id,
                 crypto_uint32 remotewindow, crypto_uint32 maxpacket,
                 crypto_uint32 *localwindow) {

    struct buf b = {channel.buf0, 0, CHANNEL_BUFSIZE};

    if (!account || !localwindow) bug_inval();
    if (!maxpacket) bug_proto();
    if (channel.maxpacket != 0) return 0;
    if (channel.pid != 0) return 0;

    /* copy the account from authorization */
    byte_copy(&channel.account, sizeof channel.account, account);

    /* set id, maxpacket, remotewindow, localwindow */
    channel.id = id;
    channel.maxpacket = maxpacket;
    channel.remotewindow = remotewindow;
    channel.localwindow = *localwindow = CHANNEL_BUFSIZE;

    /* copy PATH */
    if (!newenv_copyenv("PATH")) {
        if (!newenv_env("PATH", "/bin:/usr/bin")) return 0;
    }

    /* create env. SSH_CONNECTION */
    buf_purge(&b);
    buf_puts(&b, channel.remoteip);
    buf_puts(&b, " ");
    buf_puts(&b, channel.remoteport);
    buf_puts(&b, " ");
    buf_puts(&b, channel.localip);
    buf_puts(&b, " ");
    buf_puts(&b, channel.localport);
    buf_putnum8(&b, 0);
    if (!newenv_env("SSH_CONNECTION", (char *) b.buf)) return 0;

#ifdef _PATH_MAILDIR
    /* create env. MAIL */
    buf_purge(&b);
    buf_puts(&b, _PATH_MAILDIR);
    buf_puts(&b, "/");
    buf_puts(&b, channel.account.name);
    buf_putnum8(&b, 0);
    if (!newenv_env("MAIL", (char *) b.buf)) return 0;
#endif

    purge(channel.buf0, sizeof channel.buf0);
    return 1;
}

/*
The 'channel_openterminal' function opens terminal,
sets environment variable TERM and initial terminal windowsize.
*/
int channel_openterminal(const char *name, crypto_uint32 a, crypto_uint32 b,
                         crypto_uint32 x, crypto_uint32 y) {

    int master = -1, slave = -1, saved_errno;

    if (channel.maxpacket == 0) bug_proto();
    if (channel.pid != 0) bug_proto();
    if (channel.flagterminal == 1) bug_proto();

    if (!channel_openpty(&master, &slave)) return 0;
    if (!newenv_env("TERM", name)) {
        saved_errno = errno;
        close(master);
        close(slave);
        errno = saved_errno;
        return 0;
    }

    channel.master = master;
    channel.slave = slave;
    channel.flagterminal = 1;
    channel.a = a;
    channel.b = b;
    channel.x = x;
    channel.y = y;
    return 1;
}

/*
The 'channel_ptyresize' function sets new
terminal windowsize.
*/
void channel_ptyresize(crypto_uint32 a, crypto_uint32 b, crypto_uint32 x,
                       crypto_uint32 y) {

    struct winsize w;

    if (channel.maxpacket == 0) bug_proto();
    if (channel.pid <= 0) bug_proto();
    if (!a && !b && !x && !y) return;

    w.ws_col = a;
    w.ws_row = b;
    w.ws_xpixel = x;
    w.ws_ypixel = y;
    ioctl(channel.fd0, TIOCSWINSZ, &w);
}

/*
The 'channel_env' adds new environment variable
sent from client.
*/
int channel_env(const char *x, const char *y) {

    if (channel.maxpacket == 0) bug_proto();
    if (channel.pid != 0) bug_proto();
    if (!x || !y) bug_inval();
    return newenv_lowenv(x, y);
}

/*
The 'channel_exec' function executes new process.
If terminal is requsted, than users shell is executed,
if exec is requested, than command 'cmd' is executed.
Process is executed under appropriate users UID.
*/
int channel_exec(const char *cmd) {

    char *run[4];
    char *shell;
    char *name;
    int fd[3];
    char ln[NAME_MAX + 2];

    if (channel.maxpacket == 0) bug_proto();
    if (channel.pid != 0) bug_proto();

    if (channel.flagterminal) {
        channel.pid = channel_forkpty(fd, channel.master, channel.slave);
        if (channel.pid > 0) {
            name = ptsname(fd[0]);
            if (!name) bug();
            if (!str_copyn(channel.termname, sizeof channel.termname, name))
                bug_nomem();
        }
    }
    else { channel.pid = channel_fork(fd); }
    if (channel.pid == -1) return 0;
    if (channel.pid == 0) {
        if (!channel_droppriv(&channel.account, &shell)) _exit(111);
        if (cmd) {
            run[0] = shell;
            run[1] = (char *) "-c";
            run[2] = (char *) cmd;
            run[3] = 0;
        }
        else {
            if (!loginshell(ln, sizeof ln, shell)) bug();
            run[0] = ln;
            run[1] = 0;
        }
        sig_uncatch(SIGPIPE);
        newenv_exec(shell, run);
        _exit(111);
    }
    channel.fd0 = fd[0];
    channel.fd1 = fd[1];
    channel.fd2 = fd[2];
    channel.len0 = 0;
    /* EOF may arrive after channel open but before the session starts. */
    if (channel.remoteeof) channel_puteof();
    newenv_purge();
    if (channel.flagterminal && channel.pid > 0) {
        channel_ptyresize(channel.a, channel.b, channel.x, channel.y);
    }
    return 1;
}

/*
The 'channel_put' function adds data from
client to childs buffer.
*/
void channel_put(unsigned char *buf, long long len) {

    if (channel.maxpacket == 0) bug_proto();
    if (channel.pid == 0) bug_proto();

    if (!buf || len < 0) bug_inval();
    if ((crypto_uint32) len > channel.localwindow) bug_proto();
    channel.localwindow -= len;

    /* the child is gone or its standard input is already closed: discard
       the data instead of tearing down the whole connection, the channel
       still has to deliver the child's output and the exit-status.
       Discarded data is charged to the window too, see channel_putextended */
    if (channel.pid < 0 || channel.fd0 == -1 || channel.remoteeof) return;

    if (channel.len0 + len > CHANNEL_BUFSIZE) bug_nomem();

    byte_copy(channel.buf0 + channel.len0, len, buf);
    channel.len0 += len;
}

/* Account for extended data which this server intentionally discards. */
void channel_putextended(long long len) {

    if (channel.maxpacket == 0) bug_proto();
    if (channel.pid == 0) bug_proto();
    if (len < 0 || (crypto_uint32) len > channel.localwindow) bug_proto();
    channel.localwindow -= len;
}

/*
The 'channel_puteof' function adds information
that remote side closed standard output.
*/
void channel_puteof(void) {

    if (channel.maxpacket == 0) bug_proto();
    channel.remoteeof = 1;
    if (channel.pid == 0) return;
    if (channel.fd0 == -1) return;
    if (channel.len0 == 0 && !channel.flagterminal) {
        close(channel.fd0);
        channel.fd0 = -1;
    }
}

/*
The 'channel_close' function applies peer close as input EOF for an active
child. Before child startup it records a terminal channel state and releases
resources allocated by an earlier pty request.
*/
void channel_close(void) {

    if (channel.maxpacket == 0) bug_proto();
    if (channel.pid > 0) {
        channel.flagclosed = 1;
        channel_puteof();
        return;
    }
    if (channel.pid < 0) return;

    if (channel.master != -1) close(channel.master);
    if (channel.slave != -1) close(channel.slave);
    channel.master = -1;
    channel.slave = -1;
    channel.flagterminal = 0;
    channel.fd0 = -1;
    channel.fd1 = -1;
    channel.fd2 = -1;
    channel.pid = -1;
    newenv_purge();
}

/*
The 'channel_putisready' function returns
if child is ready accept data.
*/
int channel_putisready(void) {

    if (channel.remoteeof) return 0;

    if (channel.maxpacket == 0) return 0;
    if (channel.pid <= 0) return 0;
    if (channel.fd0 == -1) return 0;

    return (CHANNEL_BUFSIZE > channel.len0);
}

/*
The 'channel_read' function reads
data from childs standard output.
*/
long long channel_read(unsigned char *buf, long long len) {

    long long r;

    if (channel.maxpacket == 0) bug_proto();
    if (channel.pid <= 0) bug_proto();
    if (channel.fd1 == -1) bug_proto();

    if (!buf || len < 0) bug_inval();

    if (!channel.flagclosed && channel.remotewindow <= 0) return 0;

    r = len;
    if (r > 1048576) r = 1048576;
    if (!channel.flagclosed && r > channel.remotewindow)
        r = channel.remotewindow;
    r = read(channel.fd1, buf, r);
    if (r == -1) {
        if (errno == EINTR) return 0;
        if (errno == EAGAIN) return 0;
        if (errno == EWOULDBLOCK) return 0;
    }
    if (r <= 0) {
        if (!channel.flagterminal) close(channel.fd1);
        channel.fd1 = -1;
        return 0;
    }
    if (channel.flagclosed) return 0;
    channel.remotewindow -= r;
    return r;
}

/*
The 'channel_extendedread' function reads
data from childs error output.
*/
long long channel_extendedread(unsigned char *buf, long long len) {

    long long r;

    if (channel.maxpacket == 0) bug_proto();
    if (channel.pid <= 0) bug_proto();
    if (channel.fd2 == -1) bug_proto();

    if (!buf || len < 0) bug_inval();

    if (!channel.flagclosed && channel.remotewindow <= 0) return 0;

    r = len;
    if (r > 1048576) r = 1048576;
    if (!channel.flagclosed && r > channel.remotewindow)
        r = channel.remotewindow;
    r = read(channel.fd2, buf, r);
    if (r == -1) {
        if (errno == EINTR) return 0;
        if (errno == EAGAIN) return 0;
        if (errno == EWOULDBLOCK) return 0;
    }
    if (r <= 0) {
        if (!channel.flagterminal) close(channel.fd2);
        channel.fd2 = -1;
        return 0;
    }
    if (channel.flagclosed) return 0;
    channel.remotewindow -= r;
    return r;
}

/*
The 'channel_readisready' function returns
if we can read data from childs standard output.
*/
int channel_readisready(void) {

    if (channel.maxpacket == 0 || channel.pid == 0) return 0;
    if (channel.fd1 == -1) return 0;
    return (channel.flagclosed || channel.remotewindow > 0);
}

/*
The 'channel_extendedreadisready' function returns
if we can read data from childs error output.
*/
int channel_extendedreadisready(void) {

    if (channel.maxpacket == 0 || channel.pid == 0) return 0;
    if (channel.fd2 == -1) return 0;
    return (channel.flagclosed || channel.remotewindow > 0);
}

/*
The 'channel_writehangup' function drops pending data
and stops writing to childs standard input.
*/
void channel_writehangup(void) {

    if (channel.fd0 == -1) return;

    /* terminal descriptor is shared with childs standard output */
    if (!channel.flagterminal) close(channel.fd0);
    channel.fd0 = -1;
    purge(channel.buf0, channel.len0);
    channel.len0 = 0;
}

/*
The 'channel_write' function writes
data to childs standard input.
*/
int channel_write(void) {

    long long w;

    if (channel.maxpacket == 0) bug_proto();
    if (channel.pid <= 0) bug_proto();
    if (channel.fd0 == -1) bug_proto();

    if (channel.len0 <= 0) return 1;

    w = write(channel.fd0, channel.buf0, channel.len0);
    if (w == -1) {
        if (errno == EINTR) return 1;
        if (errno == EAGAIN) return 1;
        if (errno == EWOULDBLOCK) return 1;
    }
    if (w <= 0) {
        /* write error (e.g. EPIPE when the child closed stdin / exited):
           treat as a half-close, not a fatal connection error. Drop the
           pending input and let the loop drain the child's output, send
           exit-status and close the channel cleanly */
        channel_writehangup();
        return 1;
    }
    byte_copy(channel.buf0, channel.len0 - w, channel.buf0 + w);
    purge(channel.buf0 + channel.len0 - w, w);
    channel.len0 -= w;
    if (channel.remoteeof && channel.len0 == 0 && !channel.flagterminal) {
        close(channel.fd0);
        channel.fd0 = -1;
    }
    return 1;
}

/*
The 'channel_writeisready' function returns
if we can write data to childs standard input.
*/
int channel_writeisready(void) {

    if (channel.maxpacket == 0) return 0;
    if (channel.pid <= 0) return 0;
    if (channel.fd0 == -1) return 0;

    return (channel.len0 > 0);
}

/*
The 'channel_iseof' function returns
if child closed standard and error output.
*/
int channel_iseof(void) {

    if (channel.maxpacket == 0) return 0;
    if (channel.pid == 0) return 0;
    if (channel.pid == -1) return 1;
    return (channel.fd1 == -1 && channel.fd2 == -1);
}

/*
The 'channel_waitnohang' function returns
if child exited or was killed.
*/
int channel_waitnohang(int *s, int *e) {

    int r, status;

    if (!s || !e) bug_inval();
    if (channel.maxpacket == 0) bug_proto();
    if (channel.pid <= 0) return 0;

    do {
        r = waitpid(channel.pid, &status, WNOHANG);
    } while (r == -1 && errno == EINTR);
    if (r <= 0) return 0;

    if (channel.flagterminal) {
        logsys_logout(channel.account.name, channel.remoteip, channel.termname,
                      channel.pid);
    }

    if (WIFEXITED(status)) {
        *e = WEXITSTATUS(status);
        *s = 0;
    }
    else if (WIFSIGNALED(status)) {
        *e = 0;
        *s = WTERMSIG(status);
    }
    else { *e = *s = -1; }

    channel.pid = -1;
    return 1;
}

/*
Remove sensitive data from allocated memory.
*/
void channel_purge(void) {
    purge(&channel, sizeof channel);
    trymunlock(&channel, sizeof channel);
}

/*
Initialize channel structure.
*/
void channel_init(void) {
    trymlock(&channel, sizeof channel);
    purge(&channel, sizeof channel);
    channel.maxpacket = 0;
    channel.remoteeof = 0;
    channel.len0 = 0;
    channel.pid = 0;
    channel.flagterminal = 0;
    channel.fd0 = -1;
    channel.fd1 = -1;
    channel.fd2 = -1;
    channel.master = -1;
    channel.slave = -1;
}

int channel_getfd0(void) { return channel.fd0; }
int channel_getfd1(void) { return channel.fd1; }
int channel_getfd2(void) { return channel.fd2; }
long long channel_getlen0(void) { return channel.len0; }
crypto_uint32 channel_getid(void) { return channel.id; }
crypto_uint32 channel_getlocalwindow(void) { return channel.localwindow; }
void channel_incrementremotewindow(crypto_uint32 x) {
    if (x > 0xffffffffUL - channel.remotewindow) bug_proto();
    channel.remotewindow += x;
}
void channel_incrementlocalwindow(crypto_uint32 x) {
    if (x > 0xffffffffUL - channel.localwindow) bug();
    channel.localwindow += x;
}
