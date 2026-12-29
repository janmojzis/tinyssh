#!/bin/sh

cd "$(dirname "$0")" || exit 111

LANG=C
export LANG
LC_ALL=C
export LC_ALL

programs=''
sshprograms='_tinysshd-test-session-id'
links='tinysshd-makekey tinysshd-printkey'
sshlinks='tinysshnoneauthd'
autoheaders=''
objects=''
allobjects=''
testout=''
tests=''
sshtests=''

for file in *.c; do
    object=${file%.c}.o
    allobjects="$allobjects $object"
    case "$file" in
        has*.c)
            autoheaders="$autoheaders ${file%.c}.h"
            ;;
        randombytes.c)
            ;;
        _tinysshd-test-session-id.c)
            # in $sshprograms
            ;;
        sshcrypto_kex_session_id.c)
            # replaces sshcrypto_kex.o in _tinysshd-test-session-id
            ;;
        _*.c | test-crypto.c | tinysshd.c)
            programs="$programs ${file%.c}"
            ;;
        *)
            objects="$objects $object"
            ;;
    esac
done

# tests which run the OpenSSH client (${SSH-ssh}) belong to 'make test-ssh'
for file in test-*.sh; do
    if grep 'SSH-ssh' "$file" >/dev/null; then
        sshtests="$sshtests $file"
    else
        tests="$tests $file"
        testout="$testout ${file%.sh}.out"
    fi
done

(
    echo 'CC?=cc'
    echo 'CFLAGS+=-W -Wall -Os -fPIC -fwrapv -I../cryptoint'
    echo 'LDFLAGS?='
    echo 'CPPFLAGS?='
    echo

    echo 'ifeq ($(shell uname -s),Darwin)'
    echo 'CFLAGS += -Wno-deprecated-declarations'
    echo 'endif'
    echo
    echo "PROGRAMS=$programs"
    echo "SSHPROGRAMS=$sshprograms"
    echo "LINKS=$links"
    echo "SSHLINKS=$sshlinks"
    echo "OBJECTS=$objects"
    echo "ALLOBJECTS=$allobjects"
    echo "AUTOHEADERS=$autoheaders"
    echo "TESTOUT=$testout"
    echo "TESTS=$tests"
    echo "SSHTESTS=$sshtests"
    echo
    echo 'all: $(AUTOHEADERS) $(PROGRAMS) $(LINKS)'
    echo

    for header in $autoheaders; do
        : > "$header"
    done
    for object in $allobjects; do
        source=${object%.o}.c
        include=''
        if test "$source" = sshcrypto_kex_session_id.c; then
            # includes ../sshcrypto_kex.c, but the has*.h files are here
            include=' -I.'
        fi
        ${CC:-cc} -MM -isystem /usr/local/include -I../cryptoint$include "$source"
        printf '\t$(CC) $(CFLAGS) $(CPPFLAGS)%s -c %s\n' "$include" "$source"
        echo
    done
    rm -f $autoheaders

    for program in $programs $sshprograms; do
        randomobject=' randombytes.o'
        linkobjects='$(OBJECTS)'
        if test "$program" = test-crypto; then
            randomobject=''
        fi
        if test "$program" = _tinysshd-test-channel-early-eof; then
            linkobjects='$(filter-out channel_fork.o,$(OBJECTS))'
        fi
        if test "$program" = _tinysshd-test-closefrom; then
            randomobject=''
            linkobjects='p_closefrom.o'
        fi
        if test "$program" = _tinysshd-test-pty; then
            randomobject=''
            linkobjects='p_login_tty.o p_openpty.o'
        fi
        if test "$program" = _tinysshd-test-session-id; then
            linkobjects='sshcrypto_kex_session_id.o $(filter-out sshcrypto_kex.o,$(OBJECTS))'
        fi
        echo "$program: $program.o $linkobjects$randomobject libs"
        printf '\t$(CC) $(CFLAGS) $(CPPFLAGS) -o %s %s.o \\\n' \
            "$program" "$program"
        printf '\t%s $(LDFLAGS) `cat libs`%s\n' "$linkobjects" "$randomobject"
        echo
    done

    for header in $autoheaders; do
        source=${header%.h}.c
        logfile=${header%.h}.log
        echo "$header: tryfeature.sh $source libs"
        printf '\tenv CC="$(CC)" CFLAGS="$(CFLAGS)" LDFLAGS="$(LDFLAGS) `cat libs`" \\\n'
        printf '\t%s\n' "./tryfeature.sh $source >$header 2>$logfile"
        printf '\t%s\n' "cat $header"
        echo
    done

    for output in $testout; do
        script=${output%.out}.sh
        expected=${output%.out}.exp
        case "$script" in
            test-closefrom.sh | test-pty.sh)
                depends="_tinysshd-${script%.sh}"
                ;;
            *)
                depends='$(PROGRAMS) $(LINKS)'
                ;;
        esac
        echo "$output: $depends $script $expected"
        printf '\t%s\n' "sh $script >$output"
        printf '\t%s\n' "cmp $expected $output"
        echo
    done

    echo 'test: $(PROGRAMS) $(LINKS)'
    printf '\t%s\n' 'sh test.sh $(TESTS)'
    echo
    echo 'test-ssh: tinysshd-makekey $(SSHLINKS) $(SSHPROGRAMS)'
    printf '\t%s\n' 'sh test.sh $(SSHTESTS)'
    echo
    echo 'libs: trylibs.sh'
    printf '\t%s\n' 'env CC="$(CC)" ./trylibs.sh -lsocket -lnsl -lutil -lrandombytes -l25519 -l1305 -lntruprime >libs 2>libs.log'
    printf '\t%s\n' 'cat libs'
    echo
    echo 'tinysshd-makekey: tinysshd'
    printf '\t%s\n' 'rm -f tinysshd-makekey'
    printf '\t%s\n' 'ln -s tinysshd tinysshd-makekey'
    echo
    echo 'tinysshd-printkey: tinysshd'
    printf '\t%s\n' 'rm -f tinysshd-printkey'
    printf '\t%s\n' 'ln -s tinysshd tinysshd-printkey'
    echo
    echo 'tinysshnoneauthd: tinysshd'
    printf '\t%s\n' 'rm -f tinysshnoneauthd'
    printf '\t%s\n' 'ln -s tinysshd tinysshnoneauthd'
    echo
    echo 'clean:'
    printf '\t%s\n' 'rm -f *.log *.o *.out libs $(PROGRAMS) $(LINKS) $(SSHLINKS) $(SSHPROGRAMS) $(AUTOHEADERS)'
    printf '\t%s\n' 'rm -rf -- keydir keydir-ignore keydirm keydirp -m -r'
) >Makefile
