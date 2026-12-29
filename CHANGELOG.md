### 20261229 (pre-release)
- Added support for `ssh-mldsa87-p384` composite signatures, which combine ML-DSA-87 and ECDSA over NIST P-384.

Other:
- Makefile: suppress deprecated declaration warnings on macOS
- global: zero-initialize the global scratch buffers
- crypto_hash_sha*: update API (align with lib25519)
- crypto_sign*: update API (align with lib25519)
- buf: rename buf_putsharedsecret to buf_putmpint
- main_tinysshd: deliver input accepted before channel close to the command (ANT-2026-0B06HF95)
- subprocess_auth: run the authorized_keys helper in a session of its own (ANT-2026-1ZJ923EX)
- subprocess_auth: stop checking the path at the first unsafe directory (ANT-2026-8151QAQY)
- dropuidgid: change groups whenever the user ID is changed (ANT-2026-AY2FN0TD)
- channel_droppriv: refuse the session if the user name now belongs to another UID, use pw_name in the login record and MAIL (ANT-2026-GOJJG725, ANT-2026-MVJM9OCX)
- packet_auth: refuse an authorization at a random time 10 to 20 ms after its start (ANT-2026-8UFPG7U9)
- channel: reset signal actions and mask in the session child (ANT-2026-F5NL74C6)
- cleanup: tests-plan.md file removed
- poly1305: new int. scalar32/scalar64 implementations

### 20261101
- Extracted portable `p_openpty()` and `p_login_tty()` helpers from PTY session setup.

The following issues were discovered by Anthropic's OSS Scanner:
- Detached non-PTY session commands from the supervisor's controlling terminal (ANT-2026-XXAAW4IN).
- Restricted PTY permissions before changing ownership, using the open slave descriptor (ANT-2026-N0CYS4Q7).
- Passed the remaining authentication timeout to the authorized_keys helper (ANT-2026-05XP1SBC).
- Added portable p_closefrom (ANT-2026-6TL7702P).
- Stopped retrying writes after PTY input hangup to prevent a busy loop (ANT-2026-C5CA7S93).
- Checked the home and .ssh directory paths before following authorized_keys symlinks (ANT-2026-1X7WCZO8).
- Rejected non-canonical public key encodings in bundled Ed25519 verification (ANT-2026-WLSFCCD8).
- Rejected embedded NUL bytes in key-exchange algorithm name-lists (ANT-2026-C3S8DE78).
- Preserved the original pre-authentication timeout through initial key exchange (ANT-2026-LAOMU7HO).
- Ignored strict-KEX pseudo-algorithms during rekeying (ANT-2026-W96YNM9A).
- Preserved the original connection addresses when starting a session after a TCP reset (ANT-2026-9WQBV5XI).
- Enforced the unauthenticated message limit across strict-KEX sequence number resets (ANT-2026-J2GQ3C81).
- Validated the expected NEWKEYS message before resetting the receive sequence number (ANT-2026-JG01TJVM).
- Rejected unexpected packets while waiting for NEWKEYS in non-strict key exchange (ANT-2026-ENU881FU).
- Rejected trailing bytes in NEWKEYS and unsigned public-key authentication queries (ANT-2026-XZ9G6LZF).
- Charged discarded channel data to the receive window (ANT-2026-73WWMPXB).
- Discarded input after EOF and stopped sending session output after channel close (ANT-2026-VVQSA6W4).
- Emitted each log message as a single record, truncating oversized messages (ANT-2026-UZM1VY24).
- Preserved the blocking mode of inherited standard error (ANT-2026-SJBW016C).
- Rejected all-zero X25519 shared secrets in hybrid key exchange (ANT-2026-B39U58TI).

### 20261016 (pre-release)
- Removed the disabled `authorized_keys` handling test and its build integration because it depended on permissions of the build directory and its parents.
- Removed old/* directory with older build battery

### 20261001
- Installed daemon signal handlers with explicit `sigaction()` semantics.
- Rejected invalid or excess subsystem registrations at startup.
- Preserved the initial SSH session identifier length across rekeys that switch between key-exchange hash algorithms of different lengths.
- Sent SSH disconnect messages for unavailable authentication services and unexpected connection-layer messages received before authentication.
- Fixed SSH channel packet size handling and removed the `PACKET_LIMIT/2` workaround.
- Applied early channel EOF after session startup
- Applied channel close to local state
- Used _SC_OPEN_MAX when closing inherited descriptors
- Fixed user-name bounds checking during authentication
- Removed root directory permission checks when validating the path to `authorized_keys`.

### 20260906 (pre-release)
- tinyssh-convert: reject inconsistent Ed25519 key material in OpenSSH private-key files.
- Fixed `authorized_keys` path validation to check the opened file and every directory in its canonical path, including symlink targets.
- Added support for the `sntrup761x25519-sha512` key-exchange algorithm name.
- Documented the supported SSH algorithms in README.md and tinysshd(8).
- Rejected all client-supplied environment variables for security reasons, extending the existing restriction for forced commands configured with `-e` to every session.
- Expanded SSH protocol tests to cover packet parsing and framing, sequence numbers, key exchange and rekey, authentication, global requests, session channels, flow control and connection shutdown.
- Consolidated all SSH, cryptographic, makekey and printkey tests under `tests/` with a common build and runner; `make test` runs the complete standard suite while `make test-ssh` runs only tests requiring an SSH client, including forced-command environment isolation.
- Added handling for SSH global requests and fixed rejected-packet sequence numbers; thanks to @dirkson for the bug report.
- Fixed handling of SSH_MSG_IGNORE and SSH_MSG_DEBUG packets, including during strict key exchange; thanks to @Sven0nevS for the bug report.
- Fixed several SSH protocol compliance issues, including minimum packet padding, none-authentication user validation, NUL bytes in text lines, data after disconnect and unknown channel types; thanks to @Zhaodl1 for the detailed report.
- Fixed validation of public-key algorithm names.
- Fixed handling of channel half-closes, child output EOF and zero-increment window adjustments.
- Fixed PTY setup, ownership and cleanup error paths; thanks to @ishtiaqniloy for the bug report.
- Fixed logging of terminal types.
- Fixed self-pipe draining to prevent busy-polling.
- Fixed close-on-exec handling when opening files and random-data sources.
- Sanitised newlines in log messages.
- Fixed base64 padding when encoding data at a non-zero buffer offset.
- Fixed the fallback shell for accounts with an empty login shell.
- Fixed cleanup of removed environment entries and removed unused or duplicate channel and packet state.
- Stored client terminal dimensions as unsigned 32-bit values.
- Fixed systemd variable substitution in the tinysshd(8) example.

### 20260601
- Fixed validation of client-controlled channel parameters.
- Fixed packet buffer bounds in plain-text and chacha20-poly1305 packet handling.
- Fixed truncated log messages in subprocess_auth.
- Forced a minimal `maxpacket` value of 32 when opening channels.
- Fixed README.md systemd variable substitution example.

### 20260401
- Fixed session handling, now rejects out-of-order or duplicate channel requests.
- Fixed connection shutdown, timeout handling and subprocess waiting edge cases.
- Fixed inherited file-descriptor leak before fork.
- Fixed file descriptor leak in authorized_keys processing.
- Fixed log buffer purging and a potential out-of-bounds read in buf_putsharedsecret_.
- Updated makefilegen.sh to use gcc -MM -isystem /usr/local/include
- Moved LICENCE.md -> LICENSE.md

### 20260301
- Fixed crypto_sign_ed25519_tinyssh_open, now rejects signatures where S >= L (Ed25519 group order).

### 20250501
- Fixed minor strict kex violation, thanks to Fabian Bäumer and Marcus Brinkmann for the bug report.
- Updated cryptoint to version 20250414
- Added support for external lib1305

### 20250201
- Relicensed under CC0-1.0 OR 0BSD OR MIT-0 OR MIT
- Final reformatting using clang-format

### 20250126 (pre-release)
- Fixed more compiler warnings
- More used cryptoint

### 20241201 (pre-release)
- Switched to [cryptoint](https://libntruprime.cr.yp.to/libntruprime-20241021/cryptoint.html) 20241003
- Switched to tests from [SUPERCOP](https://bench.cr.yp.to/supercop.html) for crypto primitives
- Fixed various compiler warnings

### 20241111 (pre-relase)
- Fixed implicit-function-declaration warning packet_put.c (tnx @lanodan)
- Modification of the build system to a simple Makefile (old build system still in directory 'old')
- Added support for external librandombytes, lib25519, libntruprime library
- Dropped support for other NaCl-compatible external libraries
- Temporary disabled unit tests.

### 20240101
- fixed channel_forkpty() race condition between close(slave) in parent process and login_tty(slave) in child process
- fixed behavior when using terminal mode and stdin redirected to /dev/null 'ssh -tt -n'
- added an 'strict-key' key exchange kex-strict-s-v00@openssh.com (Mitigates CVE-2023-48795 "Terrapin attack")

### 20230101
- LICENCE update from  public-domain to CC0, public domain works differently depending on the country, to avoid it, set explicitly CC0
- fixed sysdep tests, tnx Johannes Nixdorf

### 20220801
- tinyssh/getln.c don't close fd in case of error
- use null fields in utmpx calls for logout
- do not reverse the argument order in LIBS
- fill utmp(x)'s ut_addr_v6 field when it exists
- updated crypto/crypto_onetimeauth_poly1305.c

### 20220311
- fixed build on big-endian platforms

### 20220305 (workaround release)
- use PACKET_LIMIT/2 as incoming maximum packet size, it's workaround for packets with miscalculated packet_length

### 20220222
- add tinysshnoneauthd

### 20220101
- add tinysshnoneauthd
- fixed return error message when second channel is requested
- man/tinysshd-{make,print}key.1 -> man/tinysshd-{make,print}key.8

### 20210601
- add tools/tinyssh-convert
- fix log error messages
- honor "max packet size" requested from the client

### 20210319
- removed sntrup4591761x25519-sha512@tinyssh.org
- added sntrup761x25519-sha512@openssh.com
