#!/bin/sh

LANG=C
export LANG
LC_ALL=C
export LC_ALL

if test "$(id -u)" = 0; then
    echo 'test-channel-close-pending: must run as a non-root user' >&2
    exit 111
fi

ssh=${SSH-ssh}
if ! command -v "$ssh" >/dev/null 2>&1; then
    echo 'test-channel-close-pending: OpenSSH client not found' >&2
    exit 111
fi

user=$(id -un) || exit 111
testdir=$(pwd) || exit 111
tmpdir=$(mktemp -d "${TMPDIR-/tmp}/tinyssh-pending.XXXXXXXXXX") || exit 111
cleanup() {
    # stop the master connection, if it is still there
    "$ssh" -F /dev/null -S "$tmpdir/master" -O exit tinyssh-pending.invalid \
        >/dev/null 2>&1
    rm -rf "$tmpdir"
}
trap cleanup EXIT HUP INT TERM

keydir=$tmpdir/keydir
./tinysshd-makekey "$keydir" >/dev/null 2>&1 || exit 111

waitfor() {
    i=0
    until "$@" >/dev/null 2>&1; do
        i=$((i + 1))
        if test "$i" -ge 200; then
            echo "test-channel-close-pending: timeout: $*" >&2
            exit 111
        fi
        sleep 0.1
    done
}

# The forced command has no output on the channel and starts to read its
# input only after the client has closed the channel, so a part of the
# input is still pending in the server at that time.
cat >"$tmpdir/command" <<EOF
exec >/dev/null 2>&1
until test -e '$tmpdir/start'; do sleep 0.1; done
wc -c >'$tmpdir/count'
mv '$tmpdir/count' '$tmpdir/done'
EOF

proxycommand="'$testdir/tinysshnoneauthd' -vv -e 'sh $tmpdir/command' '$keydir' 2>'$tmpdir/log'"

session() {
    exec "$ssh" -F /dev/null -T -S "$tmpdir/master" \
        -o "ProxyCommand=$proxycommand" \
        -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null \
        -o PreferredAuthentications=none \
        -o PubkeyAuthentication=no \
        -o PasswordAuthentication=no \
        -o KbdInteractiveAuthentication=no \
        -o LogLevel=QUIET \
        "$@" "$user@tinyssh-pending.invalid"
}

# master connection, the session below is multiplexed over it
(session -M -N -f) </dev/null >/dev/null 2>&1 || exit 111

# the server accepts 131072 bytes, the pipe to the command holds less
head -c 131072 /dev/zero >"$tmpdir/input" || exit 111
(session <"$tmpdir/input" >/dev/null 2>&1) &
waitfor grep 'SSH_MSG_CHANNEL_EOF received' "$tmpdir/log"

# the master sends SSH_MSG_CHANNEL_CLOSE and keeps the connection open
kill $!
wait $! 2>/dev/null
waitfor grep 'SSH_MSG_CHANNEL_CLOSE received' "$tmpdir/log"
sleep 1

: >"$tmpdir/start"
waitfor test -f "$tmpdir/done"

count=$(cat "$tmpdir/done") || exit 111
if test "$count" -ne 131072; then
    echo "test-channel-close-pending: command read $count of 131072 bytes" >&2
    exit 111
fi

echo 'test-channel-close-pending: ok'
