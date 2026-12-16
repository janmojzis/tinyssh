/*
20140110
20241212 - reformated using clang-format
Jan Mojzis
Public domain.
*/

#include <unistd.h>
#include <time.h>
#include "buf.h"
#include "byte.h"
#include "account.h"
#include "randommod.h"
#include "ssh.h"
#include "e.h"
#include "str.h"
#include "packetparser.h"
#include "subprocess.h"
#include "sshcrypto.h"
#include "bug.h"
#include "purge.h"
#include "log.h"
#include "packet.h"

static int packet_disconnect_(struct buf *b, crypto_uint32 reason,
                              const char *description) {

    buf_purge(b);
    buf_putnum8(b, SSH_MSG_DISCONNECT);
    buf_putnum32(b, reason);
    buf_putstring(b, description);
    buf_putstring(b, "");
    packet_put(b);
    return packet_sendall();
}

static long long monotonictime(void) {

    struct timespec t;

    if (clock_gettime(CLOCK_MONOTONIC, &t) == -1) return -1;
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}

static void refusalsleep(long long start, long long delay) {

    struct timespec t;
    long long now;

    now = monotonictime();
    if (start == -1 || now == -1) return;
    while (start + delay < now && delay < 1000000000000LL) delay *= 2;

    while (now != -1 && now < start + delay) {
        t.tv_sec = (start + delay - now) / 1000000000LL;
        t.tv_nsec = (start + delay - now) % 1000000000LL;
        nanosleep(&t, 0);
        now = monotonictime();
    }
}

#define AUTH_NONE 1
#define AUTH_PUBLICKEY 2

int packet_auth(struct buf *b, struct buf *b2, int flagnoneauth) {

    crypto_uint8 ch, flagsignature;
    int method;
    long long start = 0;
    long long pos, i, count, sign_bytes = 0;
    crypto_uint32 len;
    const char *pkname;
    int (*sign_open)(unsigned char *, long long *,
                     const unsigned char *, long long,
                     const unsigned char *) = 0;
    int (*parsesignpk)(unsigned char *, const unsigned char *, long long) = 0;
    int (*parsesignature)(unsigned char *, const unsigned char *, long long) =
        0;
    void (*putsignpk)(struct buf *, const unsigned char *) = 0;
    void (*putsignpkbase64)(struct buf *, const unsigned char *) = 0;
    unsigned char pk[sshcrypto_sign_PUBLICKEYMAX];
    unsigned char sig[sshcrypto_sign_MAX];
    long long smlen;

    buf_purge(b);

    /* parse "ssh-userauth" */
    pos = 0;
    if (!packet_getall(b, 0)) return 0;
    pos = packetparser_uint8(b->buf, b->len, pos,
                             &ch); /* SSH_MSG_SERVICE_REQUEST */
    if (ch != SSH_MSG_SERVICE_REQUEST) {
        /* RFC 4252 section 6 reserves messages 80 and above for use after
           authentication; receiving one before authentication is an error. */
        if (ch < SSH_MSG_GLOBAL_REQUEST) bug_proto();
        packet_disconnect_(b2, SSH_DISCONNECT_PROTOCOL_ERROR,
                           "unexpected message before authentication");
        return 0;
    }
    pos = packetparser_uint32(b->buf, b->len, pos, &len); /* "ssh-userauth" */
    pos = packetparser_skip(b->buf, b->len, pos, len);
    pos = packetparser_end(b->buf, b->len, pos);
    if (!str_equaln((char *) b->buf + pos - len, len, "ssh-userauth")) {
        packet_disconnect_(b2, SSH_DISCONNECT_SERVICE_NOT_AVAILABLE,
                           "service not available");
        return 0;
    }

    /* send service accept */
    b->buf[0] = SSH_MSG_SERVICE_ACCEPT;
    packet_put(b);
    if (!packet_sendall()) return 0;

    for (count = 0; count < 32; ++count) {
        /* receive userauth request */
        pkname = "unknown";
        method = 0;
        pos = 0;
        buf_purge(b);
        if (!packet_getall(b, 0)) return 0;
        pos = packetparser_uint8(b->buf, b->len, pos,
                                 &ch); /* SSH_MSG_USERAUTH_REQUEST */
        if (ch != SSH_MSG_USERAUTH_REQUEST) {
            /* RFC 4252 section 6 reserves messages 80 and above for use after
               authentication; receiving one before authentication is an error. */
            if (ch < SSH_MSG_GLOBAL_REQUEST) bug_proto();
            packet_disconnect_(b2, SSH_DISCONNECT_PROTOCOL_ERROR,
                               "unexpected message before authentication");
            return 0;
        }
        pos = packetparser_uint32(b->buf, b->len, pos, &len); /* name */
        if (len >= sizeof packet.name) bug_proto();
        pos = packetparser_copy(b->buf, b->len, pos,
                                (unsigned char *) packet.name, len);
        packet.name[len] = 0;
        for (i = 0; i < len; ++i)
            if (!packet.name[i]) bug_proto();
        pos = packetparser_uint32(b->buf, b->len, pos,
                                  &len); /* "ssh-connection" */
        pos = packetparser_skip(b->buf, b->len, pos, len);
        if (!str_equaln((char *) b->buf + pos - len, len, "ssh-connection"))
            bug_proto();

        pos = packetparser_uint32(b->buf, b->len, pos,
                                  &len); /* publickey/password/hostbased/none */
        pos = packetparser_skip(b->buf, b->len, pos, len);

        if (str_equaln((char *) b->buf + pos - len, len, "none")) {
            /*
            if auth. none is enabled verify the user against the process UID
            */
            if (flagnoneauth) {
                pkname = "none";
                pos = packetparser_end(b->buf, b->len, pos);
                method = AUTH_NONE;
            }
        }
        if (str_equaln((char *) b->buf + pos - len, len, "password"))
            pkname = "password";
        if (str_equaln((char *) b->buf + pos - len, len, "hostbased"))
            pkname = "hostbased";
        if (str_equaln((char *) b->buf + pos - len, len, "publickey")) {
            pos = packetparser_uint8(b->buf, b->len, pos, &flagsignature);

            pos = packetparser_uint32(b->buf, b->len, pos,
                                      &len); /* public key algorithm name */
            pos = packetparser_skip(b->buf, b->len, pos, len);
            if (pos >= b->len || b->buf[pos] != 0) bug_proto();
            pkname = (char *) b->buf + pos - len; /* XXX */

            sign_open = 0;
            parsesignpk = 0;
            putsignpk = 0;
            putsignpkbase64 = 0;
            parsesignature = 0;
            sign_bytes = 0;
            for (i = 0; sshcrypto_keys[i].name; ++i) {
                if (!sshcrypto_keys[i].sign_flagclient) continue;
                if (!str_equaln(pkname, len, sshcrypto_keys[i].name)) continue;
                pkname = sshcrypto_keys[i].name;
                sign_open = sshcrypto_keys[i].sign_open;
                parsesignature = sshcrypto_keys[i].parsesignature;
                parsesignpk = sshcrypto_keys[i].parsesignpk;
                putsignpk = sshcrypto_keys[i].buf_putsignpk;
                putsignpkbase64 = sshcrypto_keys[i].buf_putsignpkbase64;
                sign_bytes = sshcrypto_keys[i].sign_bytes;
                break;
            }
            if (sign_open && parsesignpk && putsignpk && putsignpkbase64 &&
                parsesignature) {
                pos = packetparser_uint32(b->buf, b->len, pos,
                                          &len); /* public key blob */
                pos = packetparser_skip(b->buf, b->len, pos, len);
                if (!parsesignpk(pk, b->buf + pos - len, len)) bug_proto();

                if (!flagsignature) {
                    /* 'publickey' ... without signature */
                    pos = packetparser_end(b->buf, b->len, pos);
                    buf_purge(b);
                    buf_putnum8(b, SSH_MSG_USERAUTH_PK_OK);
                    buf_putstring(b, pkname);
                    putsignpk(b, pk);
                    packet_put(b);
                    if (!packet_sendall()) return 0;
                    continue;
                }

                /* 'publickey' ... with signature */
                pos = packetparser_uint32(b->buf, b->len, pos,
                                          &len); /* signature blob */
                pos = packetparser_skip(b->buf, b->len, pos, len);
                if (!parsesignature(sig, b->buf + pos - len, len)) bug_proto();
                pos = packetparser_end(b->buf, b->len, pos);
                purge(b->buf + b->len - len - 4, len + 4);
                b->len -= len + 4;

                /* authenticate user - verify signature */
                buf_purge(b2);
                buf_put(b2, sig, sign_bytes);
                buf_putstringlen(b2, packet.sessionid, packet.sessionid_len);
                buf_put(b2, b->buf, b->len);

                buf_purge(b);
                if (b->alloc <= b2->len) bug_nomem();
                if (sign_open(b->buf, &smlen, b2->buf, b2->len, pk) != 0) {
                    errno = EAUTH;
                    bug();
                }
                b->len = smlen;
                buf_purge(b);

                buf_purge(b);
                putsignpkbase64(b, pk);
                buf_putnum8(b, 0);
                method = AUTH_PUBLICKEY;
            }
        }

        /* authorize user */
        if (method) {
            start = monotonictime();
            if (!account_get(&packet.account, packet.name)) {
                log_w3("auth: account ", packet.name, ": not exist");
            }
            else if (method == AUTH_NONE) {
                if (packet.account.uid == geteuid()) {
                    b->len = 0;
                    b->buf[0] = 0;
                    goto authorized;
                }
            }
            else {
                /* using authorized_keys */
                if (subprocess_auth(&packet.account, pkname,
                                    (char *) b->buf) == 0)
                    goto authorized;
            }
        }

        /* reject */
        byte_zero(&packet.account, sizeof packet.account);
        if (method) {
            /* refuse 10 to 20 ms after the start, whatever the reason,
               the time is doubled until it is past the time already spent */
            refusalsleep(start, 10000000LL + randommod(10000001LL));
        }
        log_d5("auth: ", packet.name, ": ", pkname, " rejected");
        buf_purge(b);
        buf_putnum8(b, SSH_MSG_USERAUTH_FAILURE);
        buf_putstring(b, "publickey");
        buf_putnum8(b, 0);
        packet_put(b);
        if (!packet_sendall()) return 0;
    }
    log_w1("auth: too many authentication tries");
    return 0;

authorized:
    /* authenticated + authorized */
    log_i7("auth: ", packet.name, ": ", pkname, " ", (char *) b->buf,
           " accepted");
    buf_purge(b);
    buf_putnum8(b, SSH_MSG_USERAUTH_SUCCESS);
    packet_put(b);
    if (!packet_sendall()) return 0;

    purge(pk, sizeof pk);
    purge(sig, sizeof sig);
    return 1;
}
