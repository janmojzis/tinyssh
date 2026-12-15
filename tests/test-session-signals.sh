#!/bin/sh

LANG=C
export LANG
LC_ALL=C
export LC_ALL

if test "$(id -u)" = 0; then
  echo 'test-session-signals: must run as a non-root user' >&2
  exit 111
fi

user=$(id -un) || exit 111

ssh=${SSH-ssh}
if ! command -v "$ssh" >/dev/null 2>&1; then
  echo 'test-session-signals: OpenSSH client not found' >&2
  exit 111
fi

testdir=$(pwd) || exit 111
tmpdir=$(mktemp -d "${TMPDIR-/tmp}/tinyssh-session-signals.XXXXXXXXXX") || exit 111
trap 'rm -rf "$tmpdir"' EXIT HUP INT TERM

keydir=$tmpdir/keydir
./tinysshd-makekey "$keydir" >/dev/null 2>&1 || exit 111

# The server may be started with signals ignored (nohup, '&' in a script)
# and ignored signals are inherited across fork() and execve(). The session,
# with or without a terminal, must start with the default actions anyway.
trap '' HUP INT

for flag in -T -tt; do
  for sig in HUP INT; do
    cat >"$tmpdir/server" <<EOF
#!/bin/sh
exec '$testdir/tinysshnoneauthd' -q -e 'echo started; kill -$sig \$\$; echo ignored' '$keydir'
EOF
    chmod 700 "$tmpdir/server"

    out=$(
      "$ssh" -F /dev/null "$flag" \
        -o "ProxyCommand=$tmpdir/server" \
        -o StrictHostKeyChecking=no \
        -o UserKnownHostsFile=/dev/null \
        -o PreferredAuthentications=none \
        -o PubkeyAuthentication=no \
        -o PasswordAuthentication=no \
        -o KbdInteractiveAuthentication=no \
        -o LogLevel=QUIET \
        "$user@tinyssh-session-signals.invalid" </dev/null 2>/dev/null
    )

    case "$out" in
      *ignored*)
        echo "test-session-signals: SIG$sig ignored in the session ($flag)" >&2
        exit 111
        ;;
      *started*)
        ;;
      *)
        echo "test-session-signals: session not started ($flag)" >&2
        exit 111
        ;;
    esac
  done
done

echo 'test-session-signals: ok'
