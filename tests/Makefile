CC?=cc
CFLAGS+=-W -Wall -Os -fPIC -fwrapv -I../cryptoint
LDFLAGS?=
CPPFLAGS?=

ifeq ($(shell uname -s),Darwin)
CFLAGS += -Wno-deprecated-declarations
endif

PROGRAMS= _tinysshd-printkex _tinysshd-test-auth-protocol _tinysshd-test-channel-early-eof _tinysshd-test-channel-flow _tinysshd-test-channel-protocol _tinysshd-test-closefrom _tinysshd-test-global-request _tinysshd-test-hello1 _tinysshd-test-hello2 _tinysshd-test-ignore _tinysshd-test-kex-loworder _tinysshd-test-kex-protocol _tinysshd-test-kex1 _tinysshd-test-kex2 _tinysshd-test-log _tinysshd-test-packet _tinysshd-test-pty _tinysshd-test-rekey-protocol _tinysshd-test-sequence _tinysshd-test-sig _tinysshd-unauthenticated test-crypto tinysshd
SSHPROGRAMS=_tinysshd-test-session-id
LINKS=tinysshd-makekey tinysshd-printkey
SSHLINKS=tinysshnoneauthd
OBJECTS= account.o blocking.o buf.o byte.o channel.o channel_drop.o channel_fork.o channel_forkpty.o channel_subsystem.o cleanup.o coe.o connectioninfo.o crypto_dh_x25519.o crypto_hash_sha256.o crypto_hash_sha384.o crypto_hash_sha512_lib25519.o crypto_hash_sha512_tinyssh.o crypto_kem_sntrup761_libntruprime.o crypto_kem_sntrup761_tinyssh.o crypto_kem_sntrup761x25519.o crypto_scalarmult_curve25519.o crypto_sign_ed25519_lib25519.o crypto_sign_ed25519_tinyssh.o crypto_sign_mldsa87raw.o crypto_sort_uint32.o crypto_stream_chacha20.o crypto_verify_16.o crypto_verify_32.o crypto_verify_48.o crypto_verify_96.o crypto_xof_shake128.o crypto_xof_shake256.o die.o dropuidgid.o e.o env.o fe.o fe25519.o fep384.o ge25519.o gep384.o getln.o global.o int16_optblocker.o int32_optblocker.o int64_optblocker.o int8_optblocker.o iptostr.o load.o log.o loginshell.o logsys.o main_tinysshd.o main_tinysshd_makekey.o main_tinysshd_printkey.o newenv.o nistp384.o numtostr.o open.o p_closefrom.o p_login_tty.o p_openpty.o packet.o packet_auth.o packet_channel_open.o packet_channel_recv.o packet_channel_request.o packet_channel_send.o packet_get.o packet_global_request.o packet_hello.o packet_kex.o packet_kexdh.o packet_put.o packet_recv.o packet_send.o packet_unimplemented.o packetparser.o poly1305.o poly1305_scalar32.o poly1305_scalar64.o porttostr.o randommod.o readall.o savesync.o sc25519.o scp384.o sig.o ssh.o sshcrypto.o sshcrypto_cipher.o sshcrypto_cipher_chachapoly.o sshcrypto_kex.o sshcrypto_kex_curve25519.o sshcrypto_kex_sntrup761x25519.o sshcrypto_key.o sshcrypto_key_ed25519.o sshcrypto_key_mldsa87_p384.o str.o stringparser.o subprocess_auth.o subprocess_sign.o trymlock.o uint16_optblocker.o uint32_optblocker.o uint64_optblocker.o uint8_optblocker.o writeall.o
ALLOBJECTS= _tinysshd-printkex.o _tinysshd-test-auth-protocol.o _tinysshd-test-channel-early-eof.o _tinysshd-test-channel-flow.o _tinysshd-test-channel-protocol.o _tinysshd-test-closefrom.o _tinysshd-test-global-request.o _tinysshd-test-hello1.o _tinysshd-test-hello2.o _tinysshd-test-ignore.o _tinysshd-test-kex-loworder.o _tinysshd-test-kex-protocol.o _tinysshd-test-kex1.o _tinysshd-test-kex2.o _tinysshd-test-log.o _tinysshd-test-packet.o _tinysshd-test-pty.o _tinysshd-test-rekey-protocol.o _tinysshd-test-sequence.o _tinysshd-test-session-id.o _tinysshd-test-sig.o _tinysshd-unauthenticated.o account.o blocking.o buf.o byte.o channel.o channel_drop.o channel_fork.o channel_forkpty.o channel_subsystem.o cleanup.o coe.o connectioninfo.o crypto_dh_x25519.o crypto_hash_sha256.o crypto_hash_sha384.o crypto_hash_sha512_lib25519.o crypto_hash_sha512_tinyssh.o crypto_kem_sntrup761_libntruprime.o crypto_kem_sntrup761_tinyssh.o crypto_kem_sntrup761x25519.o crypto_scalarmult_curve25519.o crypto_sign_ed25519_lib25519.o crypto_sign_ed25519_tinyssh.o crypto_sign_mldsa87raw.o crypto_sort_uint32.o crypto_stream_chacha20.o crypto_verify_16.o crypto_verify_32.o crypto_verify_48.o crypto_verify_96.o crypto_xof_shake128.o crypto_xof_shake256.o die.o dropuidgid.o e.o env.o fe.o fe25519.o fep384.o ge25519.o gep384.o getln.o global.o hasclosefrom.o haslib1305.o haslib25519.o haslibntruprime.o haslibrandombytes.o haslibutilh.o haslimits.o haslogintty.o hasmlock.o hasopenpty.o hasutilh.o hasutmp.o hasutmpaddrv6.o hasutmphost.o hasutmploginlogout.o hasutmplogwtmp.o hasutmpname.o hasutmppid.o hasutmptime.o hasutmptv.o hasutmptype.o hasutmpuser.o hasutmpx.o hasutmpxaddrv6.o hasutmpxsyslen.o hasutmpxupdwtmpx.o hasvalgrind.o int16_optblocker.o int32_optblocker.o int64_optblocker.o int8_optblocker.o iptostr.o load.o log.o loginshell.o logsys.o main_tinysshd.o main_tinysshd_makekey.o main_tinysshd_printkey.o newenv.o nistp384.o numtostr.o open.o p_closefrom.o p_login_tty.o p_openpty.o packet.o packet_auth.o packet_channel_open.o packet_channel_recv.o packet_channel_request.o packet_channel_send.o packet_get.o packet_global_request.o packet_hello.o packet_kex.o packet_kexdh.o packet_put.o packet_recv.o packet_send.o packet_unimplemented.o packetparser.o poly1305.o poly1305_scalar32.o poly1305_scalar64.o porttostr.o randombytes.o randommod.o readall.o savesync.o sc25519.o scp384.o sig.o ssh.o sshcrypto.o sshcrypto_cipher.o sshcrypto_cipher_chachapoly.o sshcrypto_kex.o sshcrypto_kex_curve25519.o sshcrypto_kex_session_id.o sshcrypto_kex_sntrup761x25519.o sshcrypto_key.o sshcrypto_key_ed25519.o sshcrypto_key_mldsa87_p384.o str.o stringparser.o subprocess_auth.o subprocess_sign.o test-crypto.o tinysshd.o trymlock.o uint16_optblocker.o uint32_optblocker.o uint64_optblocker.o uint8_optblocker.o writeall.o
AUTOHEADERS= hasclosefrom.h haslib1305.h haslib25519.h haslibntruprime.h haslibrandombytes.h haslibutilh.h haslimits.h haslogintty.h hasmlock.h hasopenpty.h hasutilh.h hasutmp.h hasutmpaddrv6.h hasutmphost.h hasutmploginlogout.h hasutmplogwtmp.h hasutmpname.h hasutmppid.h hasutmptime.h hasutmptv.h hasutmptype.h hasutmpuser.h hasutmpx.h hasutmpxaddrv6.h hasutmpxsyslen.h hasutmpxupdwtmpx.h hasvalgrind.h
TESTOUT= test-auth-protocol.out test-channel-early-eof.out test-channel-flow.out test-channel-protocol.out test-closefrom.out test-crypto-dh.out test-crypto-hash.out test-crypto-kem.out test-crypto-onetimeauth.out test-crypto-sign.out test-crypto-sort.out test-crypto-verify.out test-kex-loworder.out test-kex-protocol.out test-log.out test-packet-global-request.out test-packet-protocol.out test-packet-sequence.out test-pty.out test-rekey-protocol.out test-signal-handlers.out test-subsystem-options.out test-tinysshd-ignore.out test-tinysshd-makekey.out test-tinysshd-printkey.out test-tinysshd.out
TESTS= test-auth-protocol.sh test-channel-early-eof.sh test-channel-flow.sh test-channel-protocol.sh test-closefrom.sh test-crypto-dh.sh test-crypto-hash.sh test-crypto-kem.sh test-crypto-onetimeauth.sh test-crypto-sign.sh test-crypto-sort.sh test-crypto-verify.sh test-kex-loworder.sh test-kex-protocol.sh test-log.sh test-packet-global-request.sh test-packet-protocol.sh test-packet-sequence.sh test-pty.sh test-rekey-protocol.sh test-signal-handlers.sh test-subsystem-options.sh test-tinysshd-ignore.sh test-tinysshd-makekey.sh test-tinysshd-printkey.sh test-tinysshd.sh
SSHTESTS= test-channel-close-pending.sh test-forced-command-env.sh test-pty-hangup.sh test-session-id-rekey.sh test-session-no-pty.sh test-session-signals.sh

all: $(AUTOHEADERS) $(PROGRAMS) $(LINKS)

_tinysshd-printkex.o: _tinysshd-printkex.c sig.h log.h packet.h buf.h \
 ../cryptoint/crypto_uint8.h ../cryptoint/crypto_uint32.h sshcrypto.h \
 crypto.h ../cryptoint/crypto_int16.h ../cryptoint/crypto_int32.h \
 ../cryptoint/crypto_int64.h ../cryptoint/crypto_int8.h \
 ../cryptoint/crypto_uint16.h ../cryptoint/crypto_uint64.h \
 crypto_verify_16.h crypto_verify_32.h haslibrandombytes.h randombytes.h \
 crypto_hash_sha256.h crypto_hash_sha512.h haslib25519.h \
 crypto_kem_sntrup761.h haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h limit.h haslimits.h account.h \
 channel.h iptostr.h porttostr.h ssh.h bug.h global.h e.h packetparser.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c _tinysshd-printkex.c

_tinysshd-test-auth-protocol.o: _tinysshd-test-auth-protocol.c buf.h \
 ../cryptoint/crypto_uint8.h ../cryptoint/crypto_uint32.h global.h \
 packet.h sshcrypto.h crypto.h ../cryptoint/crypto_int16.h \
 ../cryptoint/crypto_int32.h ../cryptoint/crypto_int64.h \
 ../cryptoint/crypto_int8.h ../cryptoint/crypto_uint16.h \
 ../cryptoint/crypto_uint64.h crypto_verify_16.h crypto_verify_32.h \
 haslibrandombytes.h randombytes.h crypto_hash_sha256.h \
 crypto_hash_sha512.h haslib25519.h crypto_kem_sntrup761.h \
 haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h limit.h haslimits.h account.h \
 channel.h iptostr.h porttostr.h ssh.h str.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c _tinysshd-test-auth-protocol.c

_tinysshd-test-channel-early-eof.o: _tinysshd-test-channel-early-eof.c \
 channel.h ../cryptoint/crypto_uint32.h iptostr.h porttostr.h limit.h \
 haslimits.h account.h global.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c _tinysshd-test-channel-early-eof.c

_tinysshd-test-channel-flow.o: _tinysshd-test-channel-flow.c buf.h \
 ../cryptoint/crypto_uint8.h ../cryptoint/crypto_uint32.h channel.h \
 iptostr.h porttostr.h limit.h haslimits.h account.h global.h packet.h \
 sshcrypto.h crypto.h ../cryptoint/crypto_int16.h \
 ../cryptoint/crypto_int32.h ../cryptoint/crypto_int64.h \
 ../cryptoint/crypto_int8.h ../cryptoint/crypto_uint16.h \
 ../cryptoint/crypto_uint64.h crypto_verify_16.h crypto_verify_32.h \
 haslibrandombytes.h randombytes.h crypto_hash_sha256.h \
 crypto_hash_sha512.h haslib25519.h crypto_kem_sntrup761.h \
 haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h ssh.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c _tinysshd-test-channel-flow.c

_tinysshd-test-channel-protocol.o: _tinysshd-test-channel-protocol.c \
 account.h limit.h haslimits.h buf.h ../cryptoint/crypto_uint8.h \
 ../cryptoint/crypto_uint32.h channel.h iptostr.h porttostr.h global.h \
 packet.h sshcrypto.h crypto.h ../cryptoint/crypto_int16.h \
 ../cryptoint/crypto_int32.h ../cryptoint/crypto_int64.h \
 ../cryptoint/crypto_int8.h ../cryptoint/crypto_uint16.h \
 ../cryptoint/crypto_uint64.h crypto_verify_16.h crypto_verify_32.h \
 haslibrandombytes.h randombytes.h crypto_hash_sha256.h \
 crypto_hash_sha512.h haslib25519.h crypto_kem_sntrup761.h \
 haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h ssh.h str.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c _tinysshd-test-channel-protocol.c

_tinysshd-test-closefrom.o: _tinysshd-test-closefrom.c e.h p.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c _tinysshd-test-closefrom.c

_tinysshd-test-global-request.o: _tinysshd-test-global-request.c buf.h \
 ../cryptoint/crypto_uint8.h ../cryptoint/crypto_uint32.h global.h \
 packet.h sshcrypto.h crypto.h ../cryptoint/crypto_int16.h \
 ../cryptoint/crypto_int32.h ../cryptoint/crypto_int64.h \
 ../cryptoint/crypto_int8.h ../cryptoint/crypto_uint16.h \
 ../cryptoint/crypto_uint64.h crypto_verify_16.h crypto_verify_32.h \
 haslibrandombytes.h randombytes.h crypto_hash_sha256.h \
 crypto_hash_sha512.h haslib25519.h crypto_kem_sntrup761.h \
 haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h limit.h haslimits.h account.h \
 channel.h iptostr.h porttostr.h ssh.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c _tinysshd-test-global-request.c

_tinysshd-test-hello1.o: _tinysshd-test-hello1.c sig.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c _tinysshd-test-hello1.c

_tinysshd-test-hello2.o: _tinysshd-test-hello2.c sig.h log.h packet.h \
 buf.h ../cryptoint/crypto_uint8.h ../cryptoint/crypto_uint32.h \
 sshcrypto.h crypto.h ../cryptoint/crypto_int16.h \
 ../cryptoint/crypto_int32.h ../cryptoint/crypto_int64.h \
 ../cryptoint/crypto_int8.h ../cryptoint/crypto_uint16.h \
 ../cryptoint/crypto_uint64.h crypto_verify_16.h crypto_verify_32.h \
 haslibrandombytes.h randombytes.h crypto_hash_sha256.h \
 crypto_hash_sha512.h haslib25519.h crypto_kem_sntrup761.h \
 haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h limit.h haslimits.h account.h \
 channel.h iptostr.h porttostr.h global.h str.h writeall.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c _tinysshd-test-hello2.c

_tinysshd-test-ignore.o: _tinysshd-test-ignore.c buf.h \
 ../cryptoint/crypto_uint8.h ../cryptoint/crypto_uint32.h global.h \
 packet.h sshcrypto.h crypto.h ../cryptoint/crypto_int16.h \
 ../cryptoint/crypto_int32.h ../cryptoint/crypto_int64.h \
 ../cryptoint/crypto_int8.h ../cryptoint/crypto_uint16.h \
 ../cryptoint/crypto_uint64.h crypto_verify_16.h crypto_verify_32.h \
 haslibrandombytes.h randombytes.h crypto_hash_sha256.h \
 crypto_hash_sha512.h haslib25519.h crypto_kem_sntrup761.h \
 haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h limit.h haslimits.h account.h \
 channel.h iptostr.h porttostr.h ssh.h str.h sig.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c _tinysshd-test-ignore.c

_tinysshd-test-kex-loworder.o: _tinysshd-test-kex-loworder.c byte.h \
 crypto.h ../cryptoint/crypto_int16.h ../cryptoint/crypto_int32.h \
 ../cryptoint/crypto_int64.h ../cryptoint/crypto_int8.h \
 ../cryptoint/crypto_uint16.h ../cryptoint/crypto_uint32.h \
 ../cryptoint/crypto_uint64.h ../cryptoint/crypto_uint8.h \
 crypto_verify_16.h crypto_verify_32.h haslibrandombytes.h randombytes.h \
 crypto_hash_sha256.h crypto_hash_sha512.h haslib25519.h \
 crypto_kem_sntrup761.h haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h sshcrypto.h buf.h \
 crypto_sign_mldsa87raw.h crypto_sign_nistp384.h nistp384.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c _tinysshd-test-kex-loworder.c

_tinysshd-test-kex-protocol.o: _tinysshd-test-kex-protocol.c buf.h \
 ../cryptoint/crypto_uint8.h ../cryptoint/crypto_uint32.h global.h \
 packet.h sshcrypto.h crypto.h ../cryptoint/crypto_int16.h \
 ../cryptoint/crypto_int32.h ../cryptoint/crypto_int64.h \
 ../cryptoint/crypto_int8.h ../cryptoint/crypto_uint16.h \
 ../cryptoint/crypto_uint64.h crypto_verify_16.h crypto_verify_32.h \
 haslibrandombytes.h randombytes.h crypto_hash_sha256.h \
 crypto_hash_sha512.h haslib25519.h crypto_kem_sntrup761.h \
 haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h limit.h haslimits.h account.h \
 channel.h iptostr.h porttostr.h ssh.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c _tinysshd-test-kex-protocol.c

_tinysshd-test-kex1.o: _tinysshd-test-kex1.c sig.h log.h packet.h buf.h \
 ../cryptoint/crypto_uint8.h ../cryptoint/crypto_uint32.h sshcrypto.h \
 crypto.h ../cryptoint/crypto_int16.h ../cryptoint/crypto_int32.h \
 ../cryptoint/crypto_int64.h ../cryptoint/crypto_int8.h \
 ../cryptoint/crypto_uint16.h ../cryptoint/crypto_uint64.h \
 crypto_verify_16.h crypto_verify_32.h haslibrandombytes.h randombytes.h \
 crypto_hash_sha256.h crypto_hash_sha512.h haslib25519.h \
 crypto_kem_sntrup761.h haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h limit.h haslimits.h account.h \
 channel.h iptostr.h porttostr.h ssh.h bug.h global.h e.h packetparser.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c _tinysshd-test-kex1.c

_tinysshd-test-kex2.o: _tinysshd-test-kex2.c sig.h log.h packet.h buf.h \
 ../cryptoint/crypto_uint8.h ../cryptoint/crypto_uint32.h sshcrypto.h \
 crypto.h ../cryptoint/crypto_int16.h ../cryptoint/crypto_int32.h \
 ../cryptoint/crypto_int64.h ../cryptoint/crypto_int8.h \
 ../cryptoint/crypto_uint16.h ../cryptoint/crypto_uint64.h \
 crypto_verify_16.h crypto_verify_32.h haslibrandombytes.h randombytes.h \
 crypto_hash_sha256.h crypto_hash_sha512.h haslib25519.h \
 crypto_kem_sntrup761.h haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h limit.h haslimits.h account.h \
 channel.h iptostr.h porttostr.h ssh.h bug.h global.h e.h packetparser.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c _tinysshd-test-kex2.c

_tinysshd-test-log.o: _tinysshd-test-log.c log.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c _tinysshd-test-log.c

_tinysshd-test-packet.o: _tinysshd-test-packet.c buf.h \
 ../cryptoint/crypto_uint8.h ../cryptoint/crypto_uint32.h global.h \
 packet.h sshcrypto.h crypto.h ../cryptoint/crypto_int16.h \
 ../cryptoint/crypto_int32.h ../cryptoint/crypto_int64.h \
 ../cryptoint/crypto_int8.h ../cryptoint/crypto_uint16.h \
 ../cryptoint/crypto_uint64.h crypto_verify_16.h crypto_verify_32.h \
 haslibrandombytes.h randombytes.h crypto_hash_sha256.h \
 crypto_hash_sha512.h haslib25519.h crypto_kem_sntrup761.h \
 haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h limit.h haslimits.h account.h \
 channel.h iptostr.h porttostr.h packetparser.h ssh.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c _tinysshd-test-packet.c

_tinysshd-test-pty.o: _tinysshd-test-pty.c e.h p.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c _tinysshd-test-pty.c

_tinysshd-test-rekey-protocol.o: _tinysshd-test-rekey-protocol.c buf.h \
 ../cryptoint/crypto_uint8.h ../cryptoint/crypto_uint32.h byte.h \
 channel.h iptostr.h porttostr.h limit.h haslimits.h account.h global.h \
 packet.h sshcrypto.h crypto.h ../cryptoint/crypto_int16.h \
 ../cryptoint/crypto_int32.h ../cryptoint/crypto_int64.h \
 ../cryptoint/crypto_int8.h ../cryptoint/crypto_uint16.h \
 ../cryptoint/crypto_uint64.h crypto_verify_16.h crypto_verify_32.h \
 haslibrandombytes.h randombytes.h crypto_hash_sha256.h \
 crypto_hash_sha512.h haslib25519.h crypto_kem_sntrup761.h \
 haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h ssh.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c _tinysshd-test-rekey-protocol.c

_tinysshd-test-sequence.o: _tinysshd-test-sequence.c buf.h \
 ../cryptoint/crypto_uint8.h ../cryptoint/crypto_uint32.h global.h \
 packet.h sshcrypto.h crypto.h ../cryptoint/crypto_int16.h \
 ../cryptoint/crypto_int32.h ../cryptoint/crypto_int64.h \
 ../cryptoint/crypto_int8.h ../cryptoint/crypto_uint16.h \
 ../cryptoint/crypto_uint64.h crypto_verify_16.h crypto_verify_32.h \
 haslibrandombytes.h randombytes.h crypto_hash_sha256.h \
 crypto_hash_sha512.h haslib25519.h crypto_kem_sntrup761.h \
 haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h limit.h haslimits.h account.h \
 channel.h iptostr.h porttostr.h ssh.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c _tinysshd-test-sequence.c

_tinysshd-test-session-id.o: _tinysshd-test-session-id.c main.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c _tinysshd-test-session-id.c

_tinysshd-test-sig.o: _tinysshd-test-sig.c sig.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c _tinysshd-test-sig.c

_tinysshd-unauthenticated.o: _tinysshd-unauthenticated.c sig.h log.h \
 packet.h buf.h ../cryptoint/crypto_uint8.h ../cryptoint/crypto_uint32.h \
 sshcrypto.h crypto.h ../cryptoint/crypto_int16.h \
 ../cryptoint/crypto_int32.h ../cryptoint/crypto_int64.h \
 ../cryptoint/crypto_int8.h ../cryptoint/crypto_uint16.h \
 ../cryptoint/crypto_uint64.h crypto_verify_16.h crypto_verify_32.h \
 haslibrandombytes.h randombytes.h crypto_hash_sha256.h \
 crypto_hash_sha512.h haslib25519.h crypto_kem_sntrup761.h \
 haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h limit.h haslimits.h account.h \
 channel.h iptostr.h porttostr.h ssh.h bug.h global.h e.h packetparser.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c _tinysshd-unauthenticated.c

account.o: account.c byte.h str.h e.h account.h limit.h haslimits.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c account.c

blocking.o: blocking.c blocking.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c blocking.c

buf.o: buf.c byte.h str.h purge.h cleanup.h randombytes.h \
 haslibrandombytes.h ../cryptoint/crypto_uint32.h bug.h global.h e.h \
 log.h buf.h ../cryptoint/crypto_uint8.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c buf.c

byte.o: byte.c ../cryptoint/crypto_int16.h byte.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c byte.c

channel.o: channel.c byte.h bug.h global.h e.h log.h newenv.h purge.h \
 cleanup.h iptostr.h porttostr.h buf.h ../cryptoint/crypto_uint8.h \
 ../cryptoint/crypto_uint32.h str.h logsys.h loginshell.h trymlock.h \
 limit.h haslimits.h channel.h account.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c channel.c

channel_drop.o: channel_drop.c dropuidgid.h newenv.h logsys.h channel.h \
 ../cryptoint/crypto_uint32.h iptostr.h porttostr.h limit.h haslimits.h \
 account.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c channel_drop.c

channel_fork.o: channel_fork.c sig.h blocking.h open.h p.h e.h channel.h \
 ../cryptoint/crypto_uint32.h iptostr.h porttostr.h limit.h haslimits.h \
 account.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c channel_fork.c

channel_forkpty.o: channel_forkpty.c sig.h e.h coe.h p.h blocking.h \
 global.h channel.h ../cryptoint/crypto_uint32.h iptostr.h porttostr.h \
 limit.h haslimits.h account.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c channel_forkpty.c

channel_subsystem.o: channel_subsystem.c str.h log.h e.h channel.h \
 ../cryptoint/crypto_uint32.h iptostr.h porttostr.h limit.h haslimits.h \
 account.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c channel_subsystem.c

cleanup.o: cleanup.c cleanup.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c cleanup.c

coe.o: coe.c coe.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c coe.c

connectioninfo.o: connectioninfo.c e.h byte.h iptostr.h porttostr.h env.h \
 str.h connectioninfo.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c connectioninfo.c

crypto_dh_x25519.o: crypto_dh_x25519.c crypto_dh_x25519.h haslib25519.h \
 randombytes.h haslibrandombytes.h crypto_scalarmult_curve25519.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c crypto_dh_x25519.c

crypto_hash_sha256.o: crypto_hash_sha256.c ../cryptoint/crypto_uint32.h \
 ../cryptoint/crypto_uint64.h crypto_hash_sha256.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c crypto_hash_sha256.c

crypto_hash_sha384.o: crypto_hash_sha384.c cleanup.h \
 ../cryptoint/crypto_uint64.h crypto_hash_sha384.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c crypto_hash_sha384.c

crypto_hash_sha512_lib25519.o: crypto_hash_sha512_lib25519.c \
 haslib25519.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c crypto_hash_sha512_lib25519.c

crypto_hash_sha512_tinyssh.o: crypto_hash_sha512_tinyssh.c \
 crypto_hash_sha512.h haslib25519.h ../cryptoint/crypto_uint64.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c crypto_hash_sha512_tinyssh.c

crypto_kem_sntrup761_libntruprime.o: crypto_kem_sntrup761_libntruprime.c \
 haslibntruprime.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c crypto_kem_sntrup761_libntruprime.c

crypto_kem_sntrup761_tinyssh.o: crypto_kem_sntrup761_tinyssh.c \
 crypto_kem_sntrup761.h haslibntruprime.h ../cryptoint/crypto_uint64.h \
 ../cryptoint/crypto_uint32.h ../cryptoint/crypto_uint16.h \
 ../cryptoint/crypto_int32.h ../cryptoint/crypto_int16.h \
 ../cryptoint/crypto_int8.h randombytes.h haslibrandombytes.h \
 crypto_verify_32.h crypto_sort_uint32.h crypto_hash_sha512.h \
 haslib25519.h crypto_declassify.h hasvalgrind.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c crypto_kem_sntrup761_tinyssh.c

crypto_kem_sntrup761x25519.o: crypto_kem_sntrup761x25519.c cleanup.h \
 ../cryptoint/crypto_int16.h crypto_hash_sha512.h haslib25519.h \
 crypto_dh_x25519.h crypto_kem_sntrup761.h haslibntruprime.h \
 crypto_kem_sntrup761x25519.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c crypto_kem_sntrup761x25519.c

crypto_scalarmult_curve25519.o: crypto_scalarmult_curve25519.c cleanup.h \
 fe25519.h fe.h ../cryptoint/crypto_uint32.h ../cryptoint/crypto_uint64.h \
 ../cryptoint/crypto_uint8.h crypto_scalarmult_curve25519.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c crypto_scalarmult_curve25519.c

crypto_sign_ed25519_lib25519.o: crypto_sign_ed25519_lib25519.c \
 haslib25519.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c crypto_sign_ed25519_lib25519.c

crypto_sign_ed25519_tinyssh.o: crypto_sign_ed25519_tinyssh.c \
 crypto_sign_ed25519.h haslib25519.h randombytes.h haslibrandombytes.h \
 cleanup.h crypto_hash_sha512.h crypto_verify_32.h ge25519.h fe.h \
 ../cryptoint/crypto_uint32.h ../cryptoint/crypto_uint64.h sc25519.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c crypto_sign_ed25519_tinyssh.c

crypto_sign_mldsa87raw.o: crypto_sign_mldsa87raw.c cleanup.h \
 crypto_declassify.h hasvalgrind.h crypto_sign_mldsa87raw.h \
 crypto_sort_uint32.h ../cryptoint/crypto_uint32.h \
 ../cryptoint/crypto_uint64.h crypto_xof_shake128.h crypto_xof_shake256.h \
 randombytes.h haslibrandombytes.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c crypto_sign_mldsa87raw.c

crypto_sort_uint32.o: crypto_sort_uint32.c ../cryptoint/crypto_uint32.h \
 crypto_sort_uint32.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c crypto_sort_uint32.c

crypto_stream_chacha20.o: crypto_stream_chacha20.c \
 crypto_stream_chacha20.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c crypto_stream_chacha20.c

crypto_verify_16.o: crypto_verify_16.c ../cryptoint/crypto_int16.h \
 crypto_verify_16.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c crypto_verify_16.c

crypto_verify_32.o: crypto_verify_32.c ../cryptoint/crypto_int16.h \
 crypto_verify_32.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c crypto_verify_32.c

crypto_verify_48.o: crypto_verify_48.c ../cryptoint/crypto_int16.h \
 crypto_verify_48.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c crypto_verify_48.c

crypto_verify_96.o: crypto_verify_96.c ../cryptoint/crypto_int16.h \
 crypto_verify_96.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c crypto_verify_96.c

crypto_xof_shake128.o: crypto_xof_shake128.c cleanup.h \
 ../cryptoint/crypto_uint64.h crypto_xof_shake128.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c crypto_xof_shake128.c

crypto_xof_shake256.o: crypto_xof_shake256.c cleanup.h \
 ../cryptoint/crypto_uint64.h crypto_xof_shake256.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c crypto_xof_shake256.c

die.o: die.c global.h log.h die.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c die.c

dropuidgid.o: dropuidgid.c e.h dropuidgid.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c dropuidgid.c

e.o: e.c e.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c e.c

env.o: env.c str.h env.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c env.c

fe.o: fe.c fe.h ../cryptoint/crypto_uint32.h ../cryptoint/crypto_uint64.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c fe.c

fe25519.o: fe25519.c crypto_verify_32.h cleanup.h fe.h \
 ../cryptoint/crypto_uint32.h ../cryptoint/crypto_uint64.h fe25519.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c fe25519.c

fep384.o: fep384.c cleanup.h fep384.h ../cryptoint/crypto_uint32.h \
 ../cryptoint/crypto_uint64.h ../cryptoint/crypto_int64.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c fep384.c

ge25519.o: ge25519.c fe25519.h fe.h ../cryptoint/crypto_uint32.h \
 ../cryptoint/crypto_uint64.h cleanup.h crypto_verify_32.h ge25519.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c ge25519.c

gep384.o: gep384.c cleanup.h fep384.h ../cryptoint/crypto_uint32.h \
 ../cryptoint/crypto_uint64.h gep384.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c gep384.c

getln.o: getln.c e.h getln.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c getln.c

global.o: global.c newenv.h channel.h ../cryptoint/crypto_uint32.h \
 iptostr.h porttostr.h limit.h haslimits.h account.h packet.h buf.h \
 ../cryptoint/crypto_uint8.h sshcrypto.h crypto.h \
 ../cryptoint/crypto_int16.h ../cryptoint/crypto_int32.h \
 ../cryptoint/crypto_int64.h ../cryptoint/crypto_int8.h \
 ../cryptoint/crypto_uint16.h ../cryptoint/crypto_uint64.h \
 crypto_verify_16.h crypto_verify_32.h haslibrandombytes.h randombytes.h \
 crypto_hash_sha256.h crypto_hash_sha512.h haslib25519.h \
 crypto_kem_sntrup761.h haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h purge.h cleanup.h trymlock.h global.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c global.c

hasclosefrom.o: hasclosefrom.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c hasclosefrom.c

haslib1305.o: haslib1305.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c haslib1305.c

haslib25519.o: haslib25519.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c haslib25519.c

haslibntruprime.o: haslibntruprime.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c haslibntruprime.c

haslibrandombytes.o: haslibrandombytes.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c haslibrandombytes.c

haslibutilh.o: haslibutilh.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c haslibutilh.c

haslimits.o: haslimits.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c haslimits.c

haslogintty.o: haslogintty.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c haslogintty.c

hasmlock.o: hasmlock.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c hasmlock.c

hasopenpty.o: hasopenpty.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c hasopenpty.c

hasutilh.o: hasutilh.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c hasutilh.c

hasutmp.o: hasutmp.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c hasutmp.c

hasutmpaddrv6.o: hasutmpaddrv6.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c hasutmpaddrv6.c

hasutmphost.o: hasutmphost.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c hasutmphost.c

hasutmploginlogout.o: hasutmploginlogout.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c hasutmploginlogout.c

hasutmplogwtmp.o: hasutmplogwtmp.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c hasutmplogwtmp.c

hasutmpname.o: hasutmpname.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c hasutmpname.c

hasutmppid.o: hasutmppid.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c hasutmppid.c

hasutmptime.o: hasutmptime.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c hasutmptime.c

hasutmptv.o: hasutmptv.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c hasutmptv.c

hasutmptype.o: hasutmptype.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c hasutmptype.c

hasutmpuser.o: hasutmpuser.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c hasutmpuser.c

hasutmpx.o: hasutmpx.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c hasutmpx.c

hasutmpxaddrv6.o: hasutmpxaddrv6.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c hasutmpxaddrv6.c

hasutmpxsyslen.o: hasutmpxsyslen.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c hasutmpxsyslen.c

hasutmpxupdwtmpx.o: hasutmpxupdwtmpx.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c hasutmpxupdwtmpx.c

hasvalgrind.o: hasvalgrind.c
	$(CC) $(CFLAGS) $(CPPFLAGS) -c hasvalgrind.c

int16_optblocker.o: int16_optblocker.c ../cryptoint/crypto_int16.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c int16_optblocker.c

int32_optblocker.o: int32_optblocker.c ../cryptoint/crypto_int32.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c int32_optblocker.c

int64_optblocker.o: int64_optblocker.c ../cryptoint/crypto_int64.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c int64_optblocker.c

int8_optblocker.o: int8_optblocker.c ../cryptoint/crypto_int8.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c int8_optblocker.c

iptostr.o: iptostr.c byte.h iptostr.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c iptostr.c

load.o: load.c readall.h open.h e.h load.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c load.c

log.o: log.c writeall.h randommod.h purge.h cleanup.h numtostr.h e.h \
 log.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c log.c

loginshell.o: loginshell.c e.h loginshell.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c loginshell.c

logsys.o: logsys.c hasutilh.h hasutmpx.h hasutmpxupdwtmpx.h \
 hasutmpxsyslen.h hasutmpxaddrv6.h hasutmp.h hasutmpname.h hasutmppid.h \
 hasutmptime.h hasutmptv.h hasutmptype.h hasutmphost.h hasutmpuser.h \
 hasutmplogwtmp.h hasutmploginlogout.h hasutmpaddrv6.h str.h byte.h \
 logsys.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c logsys.c

main_tinysshd.o: main_tinysshd.c sig.h blocking.h ssh.h purge.h cleanup.h \
 open.h load.h e.h byte.h buf.h ../cryptoint/crypto_uint8.h \
 ../cryptoint/crypto_uint32.h packet.h sshcrypto.h crypto.h \
 ../cryptoint/crypto_int16.h ../cryptoint/crypto_int32.h \
 ../cryptoint/crypto_int64.h ../cryptoint/crypto_int8.h \
 ../cryptoint/crypto_uint16.h ../cryptoint/crypto_uint64.h \
 crypto_verify_16.h crypto_verify_32.h haslibrandombytes.h randombytes.h \
 crypto_hash_sha256.h crypto_hash_sha512.h haslib25519.h \
 crypto_kem_sntrup761.h haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h limit.h haslimits.h account.h \
 channel.h iptostr.h porttostr.h log.h subprocess.h global.h \
 connectioninfo.h die.h str.h main.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c main_tinysshd.c

main_tinysshd_makekey.o: main_tinysshd_makekey.c savesync.h log.h \
 sshcrypto.h buf.h ../cryptoint/crypto_uint8.h \
 ../cryptoint/crypto_uint32.h crypto.h ../cryptoint/crypto_int16.h \
 ../cryptoint/crypto_int32.h ../cryptoint/crypto_int64.h \
 ../cryptoint/crypto_int8.h ../cryptoint/crypto_uint16.h \
 ../cryptoint/crypto_uint64.h crypto_verify_16.h crypto_verify_32.h \
 haslibrandombytes.h randombytes.h crypto_hash_sha256.h \
 crypto_hash_sha512.h haslib25519.h crypto_kem_sntrup761.h \
 haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h global.h die.h main.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c main_tinysshd_makekey.c

main_tinysshd_printkey.o: main_tinysshd_printkey.c e.h load.h sshcrypto.h \
 buf.h ../cryptoint/crypto_uint8.h ../cryptoint/crypto_uint32.h crypto.h \
 ../cryptoint/crypto_int16.h ../cryptoint/crypto_int32.h \
 ../cryptoint/crypto_int64.h ../cryptoint/crypto_int8.h \
 ../cryptoint/crypto_uint16.h ../cryptoint/crypto_uint64.h \
 crypto_verify_16.h crypto_verify_32.h haslibrandombytes.h randombytes.h \
 crypto_hash_sha256.h crypto_hash_sha512.h haslib25519.h \
 crypto_kem_sntrup761.h haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h global.h log.h writeall.h die.h main.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c main_tinysshd_printkey.c

newenv.o: newenv.c e.h byte.h str.h purge.h cleanup.h bug.h global.h \
 log.h env.h trymlock.h newenv.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c newenv.c

nistp384.o: nistp384.c cleanup.h crypto_declassify.h hasvalgrind.h \
 crypto_hash_sha384.h crypto_verify_48.h crypto_verify_96.h gep384.h \
 fep384.h ../cryptoint/crypto_uint32.h ../cryptoint/crypto_uint64.h \
 nistp384.h randombytes.h haslibrandombytes.h scp384.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c nistp384.c

numtostr.o: numtostr.c numtostr.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c numtostr.c

open.o: open.c blocking.h open.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c open.c

p_closefrom.o: p_closefrom.c hasclosefrom.h p.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c p_closefrom.c

p_login_tty.o: p_login_tty.c haslogintty.h p.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c p_login_tty.c

p_openpty.o: p_openpty.c hasopenpty.h p.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c p_openpty.c

packet.o: packet.c purge.h cleanup.h trymlock.h packet.h buf.h \
 ../cryptoint/crypto_uint8.h ../cryptoint/crypto_uint32.h sshcrypto.h \
 crypto.h ../cryptoint/crypto_int16.h ../cryptoint/crypto_int32.h \
 ../cryptoint/crypto_int64.h ../cryptoint/crypto_int8.h \
 ../cryptoint/crypto_uint16.h ../cryptoint/crypto_uint64.h \
 crypto_verify_16.h crypto_verify_32.h haslibrandombytes.h randombytes.h \
 crypto_hash_sha256.h crypto_hash_sha512.h haslib25519.h \
 crypto_kem_sntrup761.h haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h limit.h haslimits.h account.h \
 channel.h iptostr.h porttostr.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c packet.c

packet_auth.o: packet_auth.c buf.h ../cryptoint/crypto_uint8.h \
 ../cryptoint/crypto_uint32.h byte.h account.h limit.h haslimits.h \
 randommod.h ssh.h e.h str.h packetparser.h subprocess.h sshcrypto.h \
 crypto.h ../cryptoint/crypto_int16.h ../cryptoint/crypto_int32.h \
 ../cryptoint/crypto_int64.h ../cryptoint/crypto_int8.h \
 ../cryptoint/crypto_uint16.h ../cryptoint/crypto_uint64.h \
 crypto_verify_16.h crypto_verify_32.h haslibrandombytes.h randombytes.h \
 crypto_hash_sha256.h crypto_hash_sha512.h haslib25519.h \
 crypto_kem_sntrup761.h haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h bug.h global.h log.h purge.h cleanup.h \
 packet.h channel.h iptostr.h porttostr.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c packet_auth.c

packet_channel_open.o: packet_channel_open.c buf.h \
 ../cryptoint/crypto_uint8.h ../cryptoint/crypto_uint32.h ssh.h e.h bug.h \
 global.h log.h packetparser.h str.h packet.h sshcrypto.h crypto.h \
 ../cryptoint/crypto_int16.h ../cryptoint/crypto_int32.h \
 ../cryptoint/crypto_int64.h ../cryptoint/crypto_int8.h \
 ../cryptoint/crypto_uint16.h ../cryptoint/crypto_uint64.h \
 crypto_verify_16.h crypto_verify_32.h haslibrandombytes.h randombytes.h \
 crypto_hash_sha256.h crypto_hash_sha512.h haslib25519.h \
 crypto_kem_sntrup761.h haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h limit.h haslimits.h account.h \
 channel.h iptostr.h porttostr.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c packet_channel_open.c

packet_channel_recv.o: packet_channel_recv.c bug.h global.h e.h log.h \
 buf.h ../cryptoint/crypto_uint8.h ../cryptoint/crypto_uint32.h channel.h \
 iptostr.h porttostr.h limit.h haslimits.h account.h ssh.h packetparser.h \
 packet.h sshcrypto.h crypto.h ../cryptoint/crypto_int16.h \
 ../cryptoint/crypto_int32.h ../cryptoint/crypto_int64.h \
 ../cryptoint/crypto_int8.h ../cryptoint/crypto_uint16.h \
 ../cryptoint/crypto_uint64.h crypto_verify_16.h crypto_verify_32.h \
 haslibrandombytes.h randombytes.h crypto_hash_sha256.h \
 crypto_hash_sha512.h haslib25519.h crypto_kem_sntrup761.h \
 haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c packet_channel_recv.c

packet_channel_request.o: packet_channel_request.c buf.h \
 ../cryptoint/crypto_uint8.h ../cryptoint/crypto_uint32.h ssh.h e.h bug.h \
 global.h log.h str.h packetparser.h packet.h sshcrypto.h crypto.h \
 ../cryptoint/crypto_int16.h ../cryptoint/crypto_int32.h \
 ../cryptoint/crypto_int64.h ../cryptoint/crypto_int8.h \
 ../cryptoint/crypto_uint16.h ../cryptoint/crypto_uint64.h \
 crypto_verify_16.h crypto_verify_32.h haslibrandombytes.h randombytes.h \
 crypto_hash_sha256.h crypto_hash_sha512.h haslib25519.h \
 crypto_kem_sntrup761.h haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h limit.h haslimits.h account.h \
 channel.h iptostr.h porttostr.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c packet_channel_request.c

packet_channel_send.o: packet_channel_send.c bug.h global.h e.h log.h \
 buf.h ../cryptoint/crypto_uint8.h ../cryptoint/crypto_uint32.h channel.h \
 iptostr.h porttostr.h limit.h haslimits.h account.h ssh.h packet.h \
 sshcrypto.h crypto.h ../cryptoint/crypto_int16.h \
 ../cryptoint/crypto_int32.h ../cryptoint/crypto_int64.h \
 ../cryptoint/crypto_int8.h ../cryptoint/crypto_uint16.h \
 ../cryptoint/crypto_uint64.h crypto_verify_16.h crypto_verify_32.h \
 haslibrandombytes.h randombytes.h crypto_hash_sha256.h \
 crypto_hash_sha512.h haslib25519.h crypto_kem_sntrup761.h \
 haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c packet_channel_send.c

packet_get.o: packet_get.c byte.h e.h bug.h global.h log.h \
 ../cryptoint/crypto_uint32.h purge.h cleanup.h ssh.h sshcrypto.h buf.h \
 ../cryptoint/crypto_uint8.h crypto.h ../cryptoint/crypto_int16.h \
 ../cryptoint/crypto_int32.h ../cryptoint/crypto_int64.h \
 ../cryptoint/crypto_int8.h ../cryptoint/crypto_uint16.h \
 ../cryptoint/crypto_uint64.h crypto_verify_16.h crypto_verify_32.h \
 haslibrandombytes.h randombytes.h crypto_hash_sha256.h \
 crypto_hash_sha512.h haslib25519.h crypto_kem_sntrup761.h \
 haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h numtostr.h packet.h limit.h \
 haslimits.h account.h channel.h iptostr.h porttostr.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c packet_get.c

packet_global_request.o: packet_global_request.c buf.h \
 ../cryptoint/crypto_uint8.h ../cryptoint/crypto_uint32.h bug.h global.h \
 e.h log.h packet.h sshcrypto.h crypto.h ../cryptoint/crypto_int16.h \
 ../cryptoint/crypto_int32.h ../cryptoint/crypto_int64.h \
 ../cryptoint/crypto_int8.h ../cryptoint/crypto_uint16.h \
 ../cryptoint/crypto_uint64.h crypto_verify_16.h crypto_verify_32.h \
 haslibrandombytes.h randombytes.h crypto_hash_sha256.h \
 crypto_hash_sha512.h haslib25519.h crypto_kem_sntrup761.h \
 haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h limit.h haslimits.h account.h \
 channel.h iptostr.h porttostr.h packetparser.h ssh.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c packet_global_request.c

packet_hello.o: packet_hello.c buf.h ../cryptoint/crypto_uint8.h \
 ../cryptoint/crypto_uint32.h byte.h writeall.h purge.h cleanup.h log.h \
 str.h getln.h e.h packet.h sshcrypto.h crypto.h \
 ../cryptoint/crypto_int16.h ../cryptoint/crypto_int32.h \
 ../cryptoint/crypto_int64.h ../cryptoint/crypto_int8.h \
 ../cryptoint/crypto_uint16.h ../cryptoint/crypto_uint64.h \
 crypto_verify_16.h crypto_verify_32.h haslibrandombytes.h randombytes.h \
 crypto_hash_sha256.h crypto_hash_sha512.h haslib25519.h \
 crypto_kem_sntrup761.h haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h limit.h haslimits.h account.h \
 channel.h iptostr.h porttostr.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c packet_hello.c

packet_kex.o: packet_kex.c buf.h ../cryptoint/crypto_uint8.h \
 ../cryptoint/crypto_uint32.h ssh.h sshcrypto.h crypto.h \
 ../cryptoint/crypto_int16.h ../cryptoint/crypto_int32.h \
 ../cryptoint/crypto_int64.h ../cryptoint/crypto_int8.h \
 ../cryptoint/crypto_uint16.h ../cryptoint/crypto_uint64.h \
 crypto_verify_16.h crypto_verify_32.h haslibrandombytes.h randombytes.h \
 crypto_hash_sha256.h crypto_hash_sha512.h haslib25519.h \
 crypto_kem_sntrup761.h haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h packetparser.h bug.h global.h e.h \
 log.h packet.h limit.h haslimits.h account.h channel.h iptostr.h \
 porttostr.h str.h stringparser.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c packet_kex.c

packet_kexdh.o: packet_kexdh.c buf.h ../cryptoint/crypto_uint8.h \
 ../cryptoint/crypto_uint32.h ssh.h e.h byte.h sshcrypto.h crypto.h \
 ../cryptoint/crypto_int16.h ../cryptoint/crypto_int32.h \
 ../cryptoint/crypto_int64.h ../cryptoint/crypto_int8.h \
 ../cryptoint/crypto_uint16.h ../cryptoint/crypto_uint64.h \
 crypto_verify_16.h crypto_verify_32.h haslibrandombytes.h randombytes.h \
 crypto_hash_sha256.h crypto_hash_sha512.h haslib25519.h \
 crypto_kem_sntrup761.h haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h packetparser.h bug.h global.h log.h \
 purge.h cleanup.h subprocess.h account.h limit.h haslimits.h packet.h \
 channel.h iptostr.h porttostr.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c packet_kexdh.c

packet_put.o: packet_put.c ../cryptoint/crypto_uint32.h buf.h \
 ../cryptoint/crypto_uint8.h bug.h global.h e.h log.h sshcrypto.h \
 crypto.h ../cryptoint/crypto_int16.h ../cryptoint/crypto_int32.h \
 ../cryptoint/crypto_int64.h ../cryptoint/crypto_int8.h \
 ../cryptoint/crypto_uint16.h ../cryptoint/crypto_uint64.h \
 crypto_verify_16.h crypto_verify_32.h haslibrandombytes.h randombytes.h \
 crypto_hash_sha256.h crypto_hash_sha512.h haslib25519.h \
 crypto_kem_sntrup761.h haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h ssh.h packet.h limit.h haslimits.h \
 account.h channel.h iptostr.h porttostr.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c packet_put.c

packet_recv.o: packet_recv.c e.h buf.h ../cryptoint/crypto_uint8.h \
 ../cryptoint/crypto_uint32.h purge.h cleanup.h packet.h sshcrypto.h \
 crypto.h ../cryptoint/crypto_int16.h ../cryptoint/crypto_int32.h \
 ../cryptoint/crypto_int64.h ../cryptoint/crypto_int8.h \
 ../cryptoint/crypto_uint16.h ../cryptoint/crypto_uint64.h \
 crypto_verify_16.h crypto_verify_32.h haslibrandombytes.h randombytes.h \
 crypto_hash_sha256.h crypto_hash_sha512.h haslib25519.h \
 crypto_kem_sntrup761.h haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h limit.h haslimits.h account.h \
 channel.h iptostr.h porttostr.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c packet_recv.c

packet_send.o: packet_send.c writeall.h e.h byte.h purge.h cleanup.h \
 packet.h buf.h ../cryptoint/crypto_uint8.h ../cryptoint/crypto_uint32.h \
 sshcrypto.h crypto.h ../cryptoint/crypto_int16.h \
 ../cryptoint/crypto_int32.h ../cryptoint/crypto_int64.h \
 ../cryptoint/crypto_int8.h ../cryptoint/crypto_uint16.h \
 ../cryptoint/crypto_uint64.h crypto_verify_16.h crypto_verify_32.h \
 haslibrandombytes.h randombytes.h crypto_hash_sha256.h \
 crypto_hash_sha512.h haslib25519.h crypto_kem_sntrup761.h \
 haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h limit.h haslimits.h account.h \
 channel.h iptostr.h porttostr.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c packet_send.c

packet_unimplemented.o: packet_unimplemented.c buf.h \
 ../cryptoint/crypto_uint8.h ../cryptoint/crypto_uint32.h ssh.h log.h \
 numtostr.h packet.h sshcrypto.h crypto.h ../cryptoint/crypto_int16.h \
 ../cryptoint/crypto_int32.h ../cryptoint/crypto_int64.h \
 ../cryptoint/crypto_int8.h ../cryptoint/crypto_uint16.h \
 ../cryptoint/crypto_uint64.h crypto_verify_16.h crypto_verify_32.h \
 haslibrandombytes.h randombytes.h crypto_hash_sha256.h \
 crypto_hash_sha512.h haslib25519.h crypto_kem_sntrup761.h \
 haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h limit.h haslimits.h account.h \
 channel.h iptostr.h porttostr.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c packet_unimplemented.c

packetparser.o: packetparser.c e.h ../cryptoint/crypto_uint32.h bug.h \
 global.h log.h byte.h packetparser.h ../cryptoint/crypto_uint8.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c packetparser.c

poly1305.o: poly1305.c poly1305.h haslib1305.h crypto_verify_16.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c poly1305.c

poly1305_scalar32.o: poly1305_scalar32.c poly1305.h haslib1305.h \
 ../cryptoint/crypto_uint32.h ../cryptoint/crypto_uint64.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c poly1305_scalar32.c

poly1305_scalar64.o: poly1305_scalar64.c poly1305.h haslib1305.h \
 ../cryptoint/crypto_uint64.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c poly1305_scalar64.c

porttostr.o: porttostr.c ../cryptoint/crypto_uint16.h porttostr.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c porttostr.c

randombytes.o: randombytes.c randombytes.h haslibrandombytes.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c randombytes.c

randommod.o: randommod.c randombytes.h haslibrandombytes.h randommod.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c randommod.c

readall.o: readall.c e.h readall.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c readall.c

savesync.o: savesync.c open.h savesync.h writeall.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c savesync.c

sc25519.o: sc25519.c ../cryptoint/crypto_int64.h \
 ../cryptoint/crypto_uint32.h ../cryptoint/crypto_uint64.h cleanup.h \
 sc25519.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c sc25519.c

scp384.o: scp384.c cleanup.h scp384.h fep384.h \
 ../cryptoint/crypto_uint32.h ../cryptoint/crypto_uint64.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c scp384.c

sig.o: sig.c sig.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c sig.c

ssh.o: ssh.c ssh.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c ssh.c

sshcrypto.o: sshcrypto.c purge.h cleanup.h bug.h global.h e.h log.h str.h \
 sshcrypto.h buf.h ../cryptoint/crypto_uint8.h \
 ../cryptoint/crypto_uint32.h crypto.h ../cryptoint/crypto_int16.h \
 ../cryptoint/crypto_int32.h ../cryptoint/crypto_int64.h \
 ../cryptoint/crypto_int8.h ../cryptoint/crypto_uint16.h \
 ../cryptoint/crypto_uint64.h crypto_verify_16.h crypto_verify_32.h \
 haslibrandombytes.h randombytes.h crypto_hash_sha256.h \
 crypto_hash_sha512.h haslib25519.h crypto_kem_sntrup761.h \
 haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c sshcrypto.c

sshcrypto_cipher.o: sshcrypto_cipher.c crypto.h \
 ../cryptoint/crypto_int16.h ../cryptoint/crypto_int32.h \
 ../cryptoint/crypto_int64.h ../cryptoint/crypto_int8.h \
 ../cryptoint/crypto_uint16.h ../cryptoint/crypto_uint32.h \
 ../cryptoint/crypto_uint64.h ../cryptoint/crypto_uint8.h \
 crypto_verify_16.h crypto_verify_32.h haslibrandombytes.h randombytes.h \
 crypto_hash_sha256.h crypto_hash_sha512.h haslib25519.h \
 crypto_kem_sntrup761.h haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h stringparser.h e.h log.h \
 bug.h global.h str.h byte.h packet.h buf.h sshcrypto.h \
 crypto_sign_mldsa87raw.h crypto_sign_nistp384.h nistp384.h limit.h \
 haslimits.h account.h channel.h iptostr.h porttostr.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c sshcrypto_cipher.c

sshcrypto_cipher_chachapoly.o: sshcrypto_cipher_chachapoly.c \
 ../cryptoint/crypto_uint32.h crypto_verify_16.h randommod.h e.h byte.h \
 purge.h cleanup.h sshcrypto.h buf.h ../cryptoint/crypto_uint8.h crypto.h \
 ../cryptoint/crypto_int16.h ../cryptoint/crypto_int32.h \
 ../cryptoint/crypto_int64.h ../cryptoint/crypto_int8.h \
 ../cryptoint/crypto_uint16.h ../cryptoint/crypto_uint64.h \
 crypto_verify_32.h haslibrandombytes.h randombytes.h \
 crypto_hash_sha256.h crypto_hash_sha512.h haslib25519.h \
 crypto_kem_sntrup761.h haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h bug.h global.h log.h packet.h limit.h \
 haslimits.h account.h channel.h iptostr.h porttostr.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c sshcrypto_cipher_chachapoly.c

sshcrypto_kex.o: sshcrypto_kex.c crypto.h ../cryptoint/crypto_int16.h \
 ../cryptoint/crypto_int32.h ../cryptoint/crypto_int64.h \
 ../cryptoint/crypto_int8.h ../cryptoint/crypto_uint16.h \
 ../cryptoint/crypto_uint32.h ../cryptoint/crypto_uint64.h \
 ../cryptoint/crypto_uint8.h crypto_verify_16.h crypto_verify_32.h \
 haslibrandombytes.h randombytes.h crypto_hash_sha256.h \
 crypto_hash_sha512.h haslib25519.h crypto_kem_sntrup761.h \
 haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h stringparser.h str.h \
 byte.h e.h log.h bug.h global.h sshcrypto.h buf.h \
 crypto_sign_mldsa87raw.h crypto_sign_nistp384.h nistp384.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c sshcrypto_kex.c

sshcrypto_kex_curve25519.o: sshcrypto_kex_curve25519.c buf.h \
 ../cryptoint/crypto_uint8.h ../cryptoint/crypto_uint32.h crypto.h \
 ../cryptoint/crypto_int16.h ../cryptoint/crypto_int32.h \
 ../cryptoint/crypto_int64.h ../cryptoint/crypto_int8.h \
 ../cryptoint/crypto_uint16.h ../cryptoint/crypto_uint64.h \
 crypto_verify_16.h crypto_verify_32.h haslibrandombytes.h randombytes.h \
 crypto_hash_sha256.h crypto_hash_sha512.h haslib25519.h \
 crypto_kem_sntrup761.h haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h purge.h cleanup.h \
 sshcrypto.h crypto_sign_mldsa87raw.h crypto_sign_nistp384.h nistp384.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c sshcrypto_kex_curve25519.c

sshcrypto_kex_session_id.o: sshcrypto_kex_session_id.c ../sshcrypto_kex.c \
 ../crypto.h ../cryptoint/crypto_int16.h ../cryptoint/crypto_int32.h \
 ../cryptoint/crypto_int64.h ../cryptoint/crypto_int8.h \
 ../cryptoint/crypto_uint16.h ../cryptoint/crypto_uint32.h \
 ../cryptoint/crypto_uint64.h ../cryptoint/crypto_uint8.h \
 ../crypto_verify_16.h ../crypto_verify_32.h haslibrandombytes.h \
 ../randombytes.h ../crypto_hash_sha256.h ../crypto_hash_sha512.h \
 haslib25519.h ../crypto_kem_sntrup761.h haslibntruprime.h \
 ../crypto_kem_sntrup761x25519.h ../crypto_onetimeauth_poly1305.h \
 haslib1305.h ../poly1305.h ../crypto_scalarmult_curve25519.h \
 ../crypto_dh_x25519.h ../crypto_sign_ed25519.h ../crypto_sort_uint32.h \
 ../crypto_stream_chacha20.h ../stringparser.h ../str.h ../byte.h ../e.h \
 ../log.h ../bug.h ../global.h ../sshcrypto.h ../buf.h \
 ../crypto_sign_mldsa87raw.h ../crypto_sign_nistp384.h ../nistp384.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -I. -c sshcrypto_kex_session_id.c

sshcrypto_kex_sntrup761x25519.o: sshcrypto_kex_sntrup761x25519.c buf.h \
 ../cryptoint/crypto_uint8.h ../cryptoint/crypto_uint32.h crypto.h \
 ../cryptoint/crypto_int16.h ../cryptoint/crypto_int32.h \
 ../cryptoint/crypto_int64.h ../cryptoint/crypto_int8.h \
 ../cryptoint/crypto_uint16.h ../cryptoint/crypto_uint64.h \
 crypto_verify_16.h crypto_verify_32.h haslibrandombytes.h randombytes.h \
 crypto_hash_sha256.h crypto_hash_sha512.h haslib25519.h \
 crypto_kem_sntrup761.h haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h sshcrypto.h \
 crypto_sign_mldsa87raw.h crypto_sign_nistp384.h nistp384.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c sshcrypto_kex_sntrup761x25519.c

sshcrypto_key.o: sshcrypto_key.c crypto.h ../cryptoint/crypto_int16.h \
 ../cryptoint/crypto_int32.h ../cryptoint/crypto_int64.h \
 ../cryptoint/crypto_int8.h ../cryptoint/crypto_uint16.h \
 ../cryptoint/crypto_uint32.h ../cryptoint/crypto_uint64.h \
 ../cryptoint/crypto_uint8.h crypto_verify_16.h crypto_verify_32.h \
 haslibrandombytes.h randombytes.h crypto_hash_sha256.h \
 crypto_hash_sha512.h haslib25519.h crypto_kem_sntrup761.h \
 haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h packetparser.h \
 stringparser.h str.h byte.h e.h log.h bug.h global.h purge.h cleanup.h \
 sshcrypto.h buf.h crypto_sign_mldsa87raw.h crypto_sign_nistp384.h \
 nistp384.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c sshcrypto_key.c

sshcrypto_key_ed25519.o: sshcrypto_key_ed25519.c crypto.h \
 ../cryptoint/crypto_int16.h ../cryptoint/crypto_int32.h \
 ../cryptoint/crypto_int64.h ../cryptoint/crypto_int8.h \
 ../cryptoint/crypto_uint16.h ../cryptoint/crypto_uint32.h \
 ../cryptoint/crypto_uint64.h ../cryptoint/crypto_uint8.h \
 crypto_verify_16.h crypto_verify_32.h haslibrandombytes.h randombytes.h \
 crypto_hash_sha256.h crypto_hash_sha512.h haslib25519.h \
 crypto_kem_sntrup761.h haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h packetparser.h buf.h \
 byte.h str.h purge.h cleanup.h sshcrypto.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c sshcrypto_key_ed25519.c

sshcrypto_key_mldsa87_p384.o: sshcrypto_key_mldsa87_p384.c byte.h \
 cleanup.h crypto_declassify.h hasvalgrind.h packetparser.h \
 ../cryptoint/crypto_uint32.h ../cryptoint/crypto_uint8.h sshcrypto.h \
 buf.h crypto.h ../cryptoint/crypto_int16.h ../cryptoint/crypto_int32.h \
 ../cryptoint/crypto_int64.h ../cryptoint/crypto_int8.h \
 ../cryptoint/crypto_uint16.h ../cryptoint/crypto_uint64.h \
 crypto_verify_16.h crypto_verify_32.h haslibrandombytes.h randombytes.h \
 crypto_hash_sha256.h crypto_hash_sha512.h haslib25519.h \
 crypto_kem_sntrup761.h haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c sshcrypto_key_mldsa87_p384.c

str.o: str.c str.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c str.c

stringparser.o: stringparser.c byte.h e.h bug.h global.h log.h \
 stringparser.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c stringparser.c

subprocess_auth.o: subprocess_auth.c str.h open.h dropuidgid.h global.h \
 e.h log.h sshcrypto.h buf.h ../cryptoint/crypto_uint8.h \
 ../cryptoint/crypto_uint32.h crypto.h ../cryptoint/crypto_int16.h \
 ../cryptoint/crypto_int32.h ../cryptoint/crypto_int64.h \
 ../cryptoint/crypto_int8.h ../cryptoint/crypto_uint16.h \
 ../cryptoint/crypto_uint64.h crypto_verify_16.h crypto_verify_32.h \
 haslibrandombytes.h randombytes.h crypto_hash_sha256.h \
 crypto_hash_sha512.h haslib25519.h crypto_kem_sntrup761.h \
 haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h getln.h bug.h limit.h haslimits.h \
 subprocess.h account.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c subprocess_auth.c

subprocess_sign.o: subprocess_sign.c load.h log.h open.h writeall.h \
 purge.h cleanup.h global.h bug.h e.h readall.h blocking.h sshcrypto.h \
 buf.h ../cryptoint/crypto_uint8.h ../cryptoint/crypto_uint32.h crypto.h \
 ../cryptoint/crypto_int16.h ../cryptoint/crypto_int32.h \
 ../cryptoint/crypto_int64.h ../cryptoint/crypto_int8.h \
 ../cryptoint/crypto_uint16.h ../cryptoint/crypto_uint64.h \
 crypto_verify_16.h crypto_verify_32.h haslibrandombytes.h randombytes.h \
 crypto_hash_sha256.h crypto_hash_sha512.h haslib25519.h \
 crypto_kem_sntrup761.h haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h crypto_sign_mldsa87raw.h \
 crypto_sign_nistp384.h nistp384.h subprocess.h account.h limit.h \
 haslimits.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c subprocess_sign.c

test-crypto.o: test-crypto.c ../cryptoint/crypto_uint8.h \
 ../cryptoint/crypto_uint32.h ../cryptoint/crypto_uint64.h \
 crypto_declassify.h hasvalgrind.h crypto.h ../cryptoint/crypto_int16.h \
 ../cryptoint/crypto_int32.h ../cryptoint/crypto_int64.h \
 ../cryptoint/crypto_int8.h ../cryptoint/crypto_uint16.h \
 crypto_verify_16.h crypto_verify_32.h haslibrandombytes.h randombytes.h \
 crypto_hash_sha256.h crypto_hash_sha512.h haslib25519.h \
 crypto_kem_sntrup761.h haslibntruprime.h crypto_kem_sntrup761x25519.h \
 crypto_onetimeauth_poly1305.h haslib1305.h poly1305.h \
 crypto_scalarmult_curve25519.h crypto_dh_x25519.h crypto_sign_ed25519.h \
 crypto_sort_uint32.h crypto_stream_chacha20.h _crypto-test_verify_16.inc \
 _crypto-test_verify_32.inc _crypto-test_verify_48.inc crypto_verify_48.h \
 _crypto-test_verify_96.inc crypto_verify_96.h \
 _crypto-test_sort_uint32.inc _crypto-test_hash_sha256.inc \
 _crypto-test_hash_sha512.inc _crypto-test_hash_sha384.inc \
 crypto_hash_sha384.h _crypto-test_xof_shake.inc crypto_xof_shake128.h \
 crypto_xof_shake256.h _crypto-test_sign_ed25519.inc \
 _crypto-test_sign_mldsa87.inc _crypto-test_sign_mldsa87raw.inc \
 crypto_sign_mldsa87raw.h _crypto-test_sign_nistp384.inc \
 crypto_sign_nistp384.h nistp384.h _crypto-test_sign_mldsa87_p384.inc \
 sshcrypto.h buf.h _crypto-test_kem_sntrup761.inc \
 _crypto-test_dh_x25519.inc _crypto-test_dh_nistp384.inc \
 crypto_dh_nistp384.h gep384.h fep384.h scp384.h \
 _crypto-test_onetimeauth_poly1305.inc
	$(CC) $(CFLAGS) $(CPPFLAGS) -c test-crypto.c

tinysshd.o: tinysshd.c str.h main.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c tinysshd.c

trymlock.o: trymlock.c hasmlock.h trymlock.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c trymlock.c

uint16_optblocker.o: uint16_optblocker.c ../cryptoint/crypto_uint16.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c uint16_optblocker.c

uint32_optblocker.o: uint32_optblocker.c ../cryptoint/crypto_uint32.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c uint32_optblocker.c

uint64_optblocker.o: uint64_optblocker.c ../cryptoint/crypto_uint64.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c uint64_optblocker.c

uint8_optblocker.o: uint8_optblocker.c ../cryptoint/crypto_uint8.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c uint8_optblocker.c

writeall.o: writeall.c e.h writeall.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c writeall.c

_tinysshd-printkex: _tinysshd-printkex.o $(OBJECTS) randombytes.o libs
	$(CC) $(CFLAGS) $(CPPFLAGS) -o _tinysshd-printkex _tinysshd-printkex.o \
	$(OBJECTS) $(LDFLAGS) `cat libs` randombytes.o

_tinysshd-test-auth-protocol: _tinysshd-test-auth-protocol.o $(OBJECTS) randombytes.o libs
	$(CC) $(CFLAGS) $(CPPFLAGS) -o _tinysshd-test-auth-protocol _tinysshd-test-auth-protocol.o \
	$(OBJECTS) $(LDFLAGS) `cat libs` randombytes.o

_tinysshd-test-channel-early-eof: _tinysshd-test-channel-early-eof.o $(filter-out channel_fork.o,$(OBJECTS)) randombytes.o libs
	$(CC) $(CFLAGS) $(CPPFLAGS) -o _tinysshd-test-channel-early-eof _tinysshd-test-channel-early-eof.o \
	$(filter-out channel_fork.o,$(OBJECTS)) $(LDFLAGS) `cat libs` randombytes.o

_tinysshd-test-channel-flow: _tinysshd-test-channel-flow.o $(OBJECTS) randombytes.o libs
	$(CC) $(CFLAGS) $(CPPFLAGS) -o _tinysshd-test-channel-flow _tinysshd-test-channel-flow.o \
	$(OBJECTS) $(LDFLAGS) `cat libs` randombytes.o

_tinysshd-test-channel-protocol: _tinysshd-test-channel-protocol.o $(OBJECTS) randombytes.o libs
	$(CC) $(CFLAGS) $(CPPFLAGS) -o _tinysshd-test-channel-protocol _tinysshd-test-channel-protocol.o \
	$(OBJECTS) $(LDFLAGS) `cat libs` randombytes.o

_tinysshd-test-closefrom: _tinysshd-test-closefrom.o p_closefrom.o libs
	$(CC) $(CFLAGS) $(CPPFLAGS) -o _tinysshd-test-closefrom _tinysshd-test-closefrom.o \
	p_closefrom.o $(LDFLAGS) `cat libs`

_tinysshd-test-global-request: _tinysshd-test-global-request.o $(OBJECTS) randombytes.o libs
	$(CC) $(CFLAGS) $(CPPFLAGS) -o _tinysshd-test-global-request _tinysshd-test-global-request.o \
	$(OBJECTS) $(LDFLAGS) `cat libs` randombytes.o

_tinysshd-test-hello1: _tinysshd-test-hello1.o $(OBJECTS) randombytes.o libs
	$(CC) $(CFLAGS) $(CPPFLAGS) -o _tinysshd-test-hello1 _tinysshd-test-hello1.o \
	$(OBJECTS) $(LDFLAGS) `cat libs` randombytes.o

_tinysshd-test-hello2: _tinysshd-test-hello2.o $(OBJECTS) randombytes.o libs
	$(CC) $(CFLAGS) $(CPPFLAGS) -o _tinysshd-test-hello2 _tinysshd-test-hello2.o \
	$(OBJECTS) $(LDFLAGS) `cat libs` randombytes.o

_tinysshd-test-ignore: _tinysshd-test-ignore.o $(OBJECTS) randombytes.o libs
	$(CC) $(CFLAGS) $(CPPFLAGS) -o _tinysshd-test-ignore _tinysshd-test-ignore.o \
	$(OBJECTS) $(LDFLAGS) `cat libs` randombytes.o

_tinysshd-test-kex-loworder: _tinysshd-test-kex-loworder.o $(OBJECTS) randombytes.o libs
	$(CC) $(CFLAGS) $(CPPFLAGS) -o _tinysshd-test-kex-loworder _tinysshd-test-kex-loworder.o \
	$(OBJECTS) $(LDFLAGS) `cat libs` randombytes.o

_tinysshd-test-kex-protocol: _tinysshd-test-kex-protocol.o $(OBJECTS) randombytes.o libs
	$(CC) $(CFLAGS) $(CPPFLAGS) -o _tinysshd-test-kex-protocol _tinysshd-test-kex-protocol.o \
	$(OBJECTS) $(LDFLAGS) `cat libs` randombytes.o

_tinysshd-test-kex1: _tinysshd-test-kex1.o $(OBJECTS) randombytes.o libs
	$(CC) $(CFLAGS) $(CPPFLAGS) -o _tinysshd-test-kex1 _tinysshd-test-kex1.o \
	$(OBJECTS) $(LDFLAGS) `cat libs` randombytes.o

_tinysshd-test-kex2: _tinysshd-test-kex2.o $(OBJECTS) randombytes.o libs
	$(CC) $(CFLAGS) $(CPPFLAGS) -o _tinysshd-test-kex2 _tinysshd-test-kex2.o \
	$(OBJECTS) $(LDFLAGS) `cat libs` randombytes.o

_tinysshd-test-log: _tinysshd-test-log.o $(OBJECTS) randombytes.o libs
	$(CC) $(CFLAGS) $(CPPFLAGS) -o _tinysshd-test-log _tinysshd-test-log.o \
	$(OBJECTS) $(LDFLAGS) `cat libs` randombytes.o

_tinysshd-test-packet: _tinysshd-test-packet.o $(OBJECTS) randombytes.o libs
	$(CC) $(CFLAGS) $(CPPFLAGS) -o _tinysshd-test-packet _tinysshd-test-packet.o \
	$(OBJECTS) $(LDFLAGS) `cat libs` randombytes.o

_tinysshd-test-pty: _tinysshd-test-pty.o p_login_tty.o p_openpty.o libs
	$(CC) $(CFLAGS) $(CPPFLAGS) -o _tinysshd-test-pty _tinysshd-test-pty.o \
	p_login_tty.o p_openpty.o $(LDFLAGS) `cat libs`

_tinysshd-test-rekey-protocol: _tinysshd-test-rekey-protocol.o $(OBJECTS) randombytes.o libs
	$(CC) $(CFLAGS) $(CPPFLAGS) -o _tinysshd-test-rekey-protocol _tinysshd-test-rekey-protocol.o \
	$(OBJECTS) $(LDFLAGS) `cat libs` randombytes.o

_tinysshd-test-sequence: _tinysshd-test-sequence.o $(OBJECTS) randombytes.o libs
	$(CC) $(CFLAGS) $(CPPFLAGS) -o _tinysshd-test-sequence _tinysshd-test-sequence.o \
	$(OBJECTS) $(LDFLAGS) `cat libs` randombytes.o

_tinysshd-test-sig: _tinysshd-test-sig.o $(OBJECTS) randombytes.o libs
	$(CC) $(CFLAGS) $(CPPFLAGS) -o _tinysshd-test-sig _tinysshd-test-sig.o \
	$(OBJECTS) $(LDFLAGS) `cat libs` randombytes.o

_tinysshd-unauthenticated: _tinysshd-unauthenticated.o $(OBJECTS) randombytes.o libs
	$(CC) $(CFLAGS) $(CPPFLAGS) -o _tinysshd-unauthenticated _tinysshd-unauthenticated.o \
	$(OBJECTS) $(LDFLAGS) `cat libs` randombytes.o

test-crypto: test-crypto.o $(OBJECTS) libs
	$(CC) $(CFLAGS) $(CPPFLAGS) -o test-crypto test-crypto.o \
	$(OBJECTS) $(LDFLAGS) `cat libs`

tinysshd: tinysshd.o $(OBJECTS) randombytes.o libs
	$(CC) $(CFLAGS) $(CPPFLAGS) -o tinysshd tinysshd.o \
	$(OBJECTS) $(LDFLAGS) `cat libs` randombytes.o

_tinysshd-test-session-id: _tinysshd-test-session-id.o sshcrypto_kex_session_id.o $(filter-out sshcrypto_kex.o,$(OBJECTS)) randombytes.o libs
	$(CC) $(CFLAGS) $(CPPFLAGS) -o _tinysshd-test-session-id _tinysshd-test-session-id.o \
	sshcrypto_kex_session_id.o $(filter-out sshcrypto_kex.o,$(OBJECTS)) $(LDFLAGS) `cat libs` randombytes.o

hasclosefrom.h: tryfeature.sh hasclosefrom.c libs
	env CC="$(CC)" CFLAGS="$(CFLAGS)" LDFLAGS="$(LDFLAGS) `cat libs`" \
	./tryfeature.sh hasclosefrom.c >hasclosefrom.h 2>hasclosefrom.log
	cat hasclosefrom.h

haslib1305.h: tryfeature.sh haslib1305.c libs
	env CC="$(CC)" CFLAGS="$(CFLAGS)" LDFLAGS="$(LDFLAGS) `cat libs`" \
	./tryfeature.sh haslib1305.c >haslib1305.h 2>haslib1305.log
	cat haslib1305.h

haslib25519.h: tryfeature.sh haslib25519.c libs
	env CC="$(CC)" CFLAGS="$(CFLAGS)" LDFLAGS="$(LDFLAGS) `cat libs`" \
	./tryfeature.sh haslib25519.c >haslib25519.h 2>haslib25519.log
	cat haslib25519.h

haslibntruprime.h: tryfeature.sh haslibntruprime.c libs
	env CC="$(CC)" CFLAGS="$(CFLAGS)" LDFLAGS="$(LDFLAGS) `cat libs`" \
	./tryfeature.sh haslibntruprime.c >haslibntruprime.h 2>haslibntruprime.log
	cat haslibntruprime.h

haslibrandombytes.h: tryfeature.sh haslibrandombytes.c libs
	env CC="$(CC)" CFLAGS="$(CFLAGS)" LDFLAGS="$(LDFLAGS) `cat libs`" \
	./tryfeature.sh haslibrandombytes.c >haslibrandombytes.h 2>haslibrandombytes.log
	cat haslibrandombytes.h

haslibutilh.h: tryfeature.sh haslibutilh.c libs
	env CC="$(CC)" CFLAGS="$(CFLAGS)" LDFLAGS="$(LDFLAGS) `cat libs`" \
	./tryfeature.sh haslibutilh.c >haslibutilh.h 2>haslibutilh.log
	cat haslibutilh.h

haslimits.h: tryfeature.sh haslimits.c libs
	env CC="$(CC)" CFLAGS="$(CFLAGS)" LDFLAGS="$(LDFLAGS) `cat libs`" \
	./tryfeature.sh haslimits.c >haslimits.h 2>haslimits.log
	cat haslimits.h

haslogintty.h: tryfeature.sh haslogintty.c libs
	env CC="$(CC)" CFLAGS="$(CFLAGS)" LDFLAGS="$(LDFLAGS) `cat libs`" \
	./tryfeature.sh haslogintty.c >haslogintty.h 2>haslogintty.log
	cat haslogintty.h

hasmlock.h: tryfeature.sh hasmlock.c libs
	env CC="$(CC)" CFLAGS="$(CFLAGS)" LDFLAGS="$(LDFLAGS) `cat libs`" \
	./tryfeature.sh hasmlock.c >hasmlock.h 2>hasmlock.log
	cat hasmlock.h

hasopenpty.h: tryfeature.sh hasopenpty.c libs
	env CC="$(CC)" CFLAGS="$(CFLAGS)" LDFLAGS="$(LDFLAGS) `cat libs`" \
	./tryfeature.sh hasopenpty.c >hasopenpty.h 2>hasopenpty.log
	cat hasopenpty.h

hasutilh.h: tryfeature.sh hasutilh.c libs
	env CC="$(CC)" CFLAGS="$(CFLAGS)" LDFLAGS="$(LDFLAGS) `cat libs`" \
	./tryfeature.sh hasutilh.c >hasutilh.h 2>hasutilh.log
	cat hasutilh.h

hasutmp.h: tryfeature.sh hasutmp.c libs
	env CC="$(CC)" CFLAGS="$(CFLAGS)" LDFLAGS="$(LDFLAGS) `cat libs`" \
	./tryfeature.sh hasutmp.c >hasutmp.h 2>hasutmp.log
	cat hasutmp.h

hasutmpaddrv6.h: tryfeature.sh hasutmpaddrv6.c libs
	env CC="$(CC)" CFLAGS="$(CFLAGS)" LDFLAGS="$(LDFLAGS) `cat libs`" \
	./tryfeature.sh hasutmpaddrv6.c >hasutmpaddrv6.h 2>hasutmpaddrv6.log
	cat hasutmpaddrv6.h

hasutmphost.h: tryfeature.sh hasutmphost.c libs
	env CC="$(CC)" CFLAGS="$(CFLAGS)" LDFLAGS="$(LDFLAGS) `cat libs`" \
	./tryfeature.sh hasutmphost.c >hasutmphost.h 2>hasutmphost.log
	cat hasutmphost.h

hasutmploginlogout.h: tryfeature.sh hasutmploginlogout.c libs
	env CC="$(CC)" CFLAGS="$(CFLAGS)" LDFLAGS="$(LDFLAGS) `cat libs`" \
	./tryfeature.sh hasutmploginlogout.c >hasutmploginlogout.h 2>hasutmploginlogout.log
	cat hasutmploginlogout.h

hasutmplogwtmp.h: tryfeature.sh hasutmplogwtmp.c libs
	env CC="$(CC)" CFLAGS="$(CFLAGS)" LDFLAGS="$(LDFLAGS) `cat libs`" \
	./tryfeature.sh hasutmplogwtmp.c >hasutmplogwtmp.h 2>hasutmplogwtmp.log
	cat hasutmplogwtmp.h

hasutmpname.h: tryfeature.sh hasutmpname.c libs
	env CC="$(CC)" CFLAGS="$(CFLAGS)" LDFLAGS="$(LDFLAGS) `cat libs`" \
	./tryfeature.sh hasutmpname.c >hasutmpname.h 2>hasutmpname.log
	cat hasutmpname.h

hasutmppid.h: tryfeature.sh hasutmppid.c libs
	env CC="$(CC)" CFLAGS="$(CFLAGS)" LDFLAGS="$(LDFLAGS) `cat libs`" \
	./tryfeature.sh hasutmppid.c >hasutmppid.h 2>hasutmppid.log
	cat hasutmppid.h

hasutmptime.h: tryfeature.sh hasutmptime.c libs
	env CC="$(CC)" CFLAGS="$(CFLAGS)" LDFLAGS="$(LDFLAGS) `cat libs`" \
	./tryfeature.sh hasutmptime.c >hasutmptime.h 2>hasutmptime.log
	cat hasutmptime.h

hasutmptv.h: tryfeature.sh hasutmptv.c libs
	env CC="$(CC)" CFLAGS="$(CFLAGS)" LDFLAGS="$(LDFLAGS) `cat libs`" \
	./tryfeature.sh hasutmptv.c >hasutmptv.h 2>hasutmptv.log
	cat hasutmptv.h

hasutmptype.h: tryfeature.sh hasutmptype.c libs
	env CC="$(CC)" CFLAGS="$(CFLAGS)" LDFLAGS="$(LDFLAGS) `cat libs`" \
	./tryfeature.sh hasutmptype.c >hasutmptype.h 2>hasutmptype.log
	cat hasutmptype.h

hasutmpuser.h: tryfeature.sh hasutmpuser.c libs
	env CC="$(CC)" CFLAGS="$(CFLAGS)" LDFLAGS="$(LDFLAGS) `cat libs`" \
	./tryfeature.sh hasutmpuser.c >hasutmpuser.h 2>hasutmpuser.log
	cat hasutmpuser.h

hasutmpx.h: tryfeature.sh hasutmpx.c libs
	env CC="$(CC)" CFLAGS="$(CFLAGS)" LDFLAGS="$(LDFLAGS) `cat libs`" \
	./tryfeature.sh hasutmpx.c >hasutmpx.h 2>hasutmpx.log
	cat hasutmpx.h

hasutmpxaddrv6.h: tryfeature.sh hasutmpxaddrv6.c libs
	env CC="$(CC)" CFLAGS="$(CFLAGS)" LDFLAGS="$(LDFLAGS) `cat libs`" \
	./tryfeature.sh hasutmpxaddrv6.c >hasutmpxaddrv6.h 2>hasutmpxaddrv6.log
	cat hasutmpxaddrv6.h

hasutmpxsyslen.h: tryfeature.sh hasutmpxsyslen.c libs
	env CC="$(CC)" CFLAGS="$(CFLAGS)" LDFLAGS="$(LDFLAGS) `cat libs`" \
	./tryfeature.sh hasutmpxsyslen.c >hasutmpxsyslen.h 2>hasutmpxsyslen.log
	cat hasutmpxsyslen.h

hasutmpxupdwtmpx.h: tryfeature.sh hasutmpxupdwtmpx.c libs
	env CC="$(CC)" CFLAGS="$(CFLAGS)" LDFLAGS="$(LDFLAGS) `cat libs`" \
	./tryfeature.sh hasutmpxupdwtmpx.c >hasutmpxupdwtmpx.h 2>hasutmpxupdwtmpx.log
	cat hasutmpxupdwtmpx.h

hasvalgrind.h: tryfeature.sh hasvalgrind.c libs
	env CC="$(CC)" CFLAGS="$(CFLAGS)" LDFLAGS="$(LDFLAGS) `cat libs`" \
	./tryfeature.sh hasvalgrind.c >hasvalgrind.h 2>hasvalgrind.log
	cat hasvalgrind.h

test-auth-protocol.out: $(PROGRAMS) $(LINKS) test-auth-protocol.sh test-auth-protocol.exp
	sh test-auth-protocol.sh >test-auth-protocol.out
	cmp test-auth-protocol.exp test-auth-protocol.out

test-channel-early-eof.out: $(PROGRAMS) $(LINKS) test-channel-early-eof.sh test-channel-early-eof.exp
	sh test-channel-early-eof.sh >test-channel-early-eof.out
	cmp test-channel-early-eof.exp test-channel-early-eof.out

test-channel-flow.out: $(PROGRAMS) $(LINKS) test-channel-flow.sh test-channel-flow.exp
	sh test-channel-flow.sh >test-channel-flow.out
	cmp test-channel-flow.exp test-channel-flow.out

test-channel-protocol.out: $(PROGRAMS) $(LINKS) test-channel-protocol.sh test-channel-protocol.exp
	sh test-channel-protocol.sh >test-channel-protocol.out
	cmp test-channel-protocol.exp test-channel-protocol.out

test-closefrom.out: _tinysshd-test-closefrom test-closefrom.sh test-closefrom.exp
	sh test-closefrom.sh >test-closefrom.out
	cmp test-closefrom.exp test-closefrom.out

test-crypto-dh.out: $(PROGRAMS) $(LINKS) test-crypto-dh.sh test-crypto-dh.exp
	sh test-crypto-dh.sh >test-crypto-dh.out
	cmp test-crypto-dh.exp test-crypto-dh.out

test-crypto-hash.out: $(PROGRAMS) $(LINKS) test-crypto-hash.sh test-crypto-hash.exp
	sh test-crypto-hash.sh >test-crypto-hash.out
	cmp test-crypto-hash.exp test-crypto-hash.out

test-crypto-kem.out: $(PROGRAMS) $(LINKS) test-crypto-kem.sh test-crypto-kem.exp
	sh test-crypto-kem.sh >test-crypto-kem.out
	cmp test-crypto-kem.exp test-crypto-kem.out

test-crypto-onetimeauth.out: $(PROGRAMS) $(LINKS) test-crypto-onetimeauth.sh test-crypto-onetimeauth.exp
	sh test-crypto-onetimeauth.sh >test-crypto-onetimeauth.out
	cmp test-crypto-onetimeauth.exp test-crypto-onetimeauth.out

test-crypto-sign.out: $(PROGRAMS) $(LINKS) test-crypto-sign.sh test-crypto-sign.exp
	sh test-crypto-sign.sh >test-crypto-sign.out
	cmp test-crypto-sign.exp test-crypto-sign.out

test-crypto-sort.out: $(PROGRAMS) $(LINKS) test-crypto-sort.sh test-crypto-sort.exp
	sh test-crypto-sort.sh >test-crypto-sort.out
	cmp test-crypto-sort.exp test-crypto-sort.out

test-crypto-verify.out: $(PROGRAMS) $(LINKS) test-crypto-verify.sh test-crypto-verify.exp
	sh test-crypto-verify.sh >test-crypto-verify.out
	cmp test-crypto-verify.exp test-crypto-verify.out

test-kex-loworder.out: $(PROGRAMS) $(LINKS) test-kex-loworder.sh test-kex-loworder.exp
	sh test-kex-loworder.sh >test-kex-loworder.out
	cmp test-kex-loworder.exp test-kex-loworder.out

test-kex-protocol.out: $(PROGRAMS) $(LINKS) test-kex-protocol.sh test-kex-protocol.exp
	sh test-kex-protocol.sh >test-kex-protocol.out
	cmp test-kex-protocol.exp test-kex-protocol.out

test-log.out: $(PROGRAMS) $(LINKS) test-log.sh test-log.exp
	sh test-log.sh >test-log.out
	cmp test-log.exp test-log.out

test-packet-global-request.out: $(PROGRAMS) $(LINKS) test-packet-global-request.sh test-packet-global-request.exp
	sh test-packet-global-request.sh >test-packet-global-request.out
	cmp test-packet-global-request.exp test-packet-global-request.out

test-packet-protocol.out: $(PROGRAMS) $(LINKS) test-packet-protocol.sh test-packet-protocol.exp
	sh test-packet-protocol.sh >test-packet-protocol.out
	cmp test-packet-protocol.exp test-packet-protocol.out

test-packet-sequence.out: $(PROGRAMS) $(LINKS) test-packet-sequence.sh test-packet-sequence.exp
	sh test-packet-sequence.sh >test-packet-sequence.out
	cmp test-packet-sequence.exp test-packet-sequence.out

test-pty.out: _tinysshd-test-pty test-pty.sh test-pty.exp
	sh test-pty.sh >test-pty.out
	cmp test-pty.exp test-pty.out

test-rekey-protocol.out: $(PROGRAMS) $(LINKS) test-rekey-protocol.sh test-rekey-protocol.exp
	sh test-rekey-protocol.sh >test-rekey-protocol.out
	cmp test-rekey-protocol.exp test-rekey-protocol.out

test-signal-handlers.out: $(PROGRAMS) $(LINKS) test-signal-handlers.sh test-signal-handlers.exp
	sh test-signal-handlers.sh >test-signal-handlers.out
	cmp test-signal-handlers.exp test-signal-handlers.out

test-subsystem-options.out: $(PROGRAMS) $(LINKS) test-subsystem-options.sh test-subsystem-options.exp
	sh test-subsystem-options.sh >test-subsystem-options.out
	cmp test-subsystem-options.exp test-subsystem-options.out

test-tinysshd-ignore.out: $(PROGRAMS) $(LINKS) test-tinysshd-ignore.sh test-tinysshd-ignore.exp
	sh test-tinysshd-ignore.sh >test-tinysshd-ignore.out
	cmp test-tinysshd-ignore.exp test-tinysshd-ignore.out

test-tinysshd-makekey.out: $(PROGRAMS) $(LINKS) test-tinysshd-makekey.sh test-tinysshd-makekey.exp
	sh test-tinysshd-makekey.sh >test-tinysshd-makekey.out
	cmp test-tinysshd-makekey.exp test-tinysshd-makekey.out

test-tinysshd-printkey.out: $(PROGRAMS) $(LINKS) test-tinysshd-printkey.sh test-tinysshd-printkey.exp
	sh test-tinysshd-printkey.sh >test-tinysshd-printkey.out
	cmp test-tinysshd-printkey.exp test-tinysshd-printkey.out

test-tinysshd.out: $(PROGRAMS) $(LINKS) test-tinysshd.sh test-tinysshd.exp
	sh test-tinysshd.sh >test-tinysshd.out
	cmp test-tinysshd.exp test-tinysshd.out

test: $(PROGRAMS) $(LINKS)
	sh test.sh $(TESTS)

test-ssh: tinysshd-makekey $(SSHLINKS) $(SSHPROGRAMS)
	sh test.sh $(SSHTESTS)

libs: trylibs.sh
	env CC="$(CC)" ./trylibs.sh -lsocket -lnsl -lutil -lrandombytes -l25519 -l1305 -lntruprime >libs 2>libs.log
	cat libs

tinysshd-makekey: tinysshd
	rm -f tinysshd-makekey
	ln -s tinysshd tinysshd-makekey

tinysshd-printkey: tinysshd
	rm -f tinysshd-printkey
	ln -s tinysshd tinysshd-printkey

tinysshnoneauthd: tinysshd
	rm -f tinysshnoneauthd
	ln -s tinysshd tinysshnoneauthd

clean:
	rm -f *.log *.o *.out libs $(PROGRAMS) $(LINKS) $(SSHLINKS) $(SSHPROGRAMS) $(AUTOHEADERS)
	rm -rf -- keydir keydir-ignore keydirm keydirp -m -r
