#!/bin/sh

cleanup() {
  ex=$?
  rm -rf -- keydirp -r
  exit "${ex}"
}
trap "cleanup" EXIT TERM INT

mkdir keydirp

echo '--- tinysshd-printkey prints help'
echo
./tinysshd-printkey 2>/dev/null
echo $?
echo

printf '%s\n' xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx > keydirp/ed25519.pk || exit 111
./test-crypto mldsa87-p384-publickey > keydirp/mldsa87-p384.pk || exit 111

echo '--- tinysshd-printkey prints keys'
echo
./tinysshd-printkey keydirp
echo $?
echo

mv keydirp/mldsa87-p384.pk keydirp/mldsa87-p384.pk.bk || exit 111

echo '--- tinysshd-printkey prints only ssh-ed25519 key'
echo
./tinysshd-printkey keydirp
echo $?
echo

mv keydirp/mldsa87-p384.pk.bk keydirp/mldsa87-p384.pk || exit 111
mv keydirp/ed25519.pk keydirp/ed25519.pk.bk

echo '--- tinysshd-printkey prints only ssh-mldsa87-p384 key'
echo
./tinysshd-printkey keydirp
echo $?
echo


echo "--- tinysshd-printkey handles '-r' parameter (prints help)"
echo
./tinysshd-printkey -r 2>/dev/null
echo $?
echo

./tinysshd-makekey -- -r 2>/dev/null || :

echo "--- tinysshd-printkey prints keys from '-r' key-directory"
echo
./tinysshd-printkey -- -r 1>/dev/null
echo $?
echo

exit 0
