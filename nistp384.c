#include <limits.h>
#include "cleanup.h"
#include "crypto_declassify.h"
#include "crypto_hash_sha384.h"
#include "crypto_verify_48.h"
#include "crypto_verify_96.h"
#include "gep384.h"
#include "nistp384.h"
#include "randombytes.h"
#include "scp384.h"

int nistp384_keypair(unsigned char *pk, unsigned char *sk) {
    scp384 d;
    gep384 point;
    int err;

    do {
        /* Hash fresh entropy in place and accept only scalars in [1, n-1]. */
        randombytes(sk, nistp384_SECRETKEYBYTES);
        crypto_hash_sha384(sk, sk, nistp384_SECRETKEYBYTES);
        err = scp384_frombytes(d, sk);
        crypto_declassify(&err, sizeof err);
        if (err) continue;

        /* Compute Q = dG and retry with fresh entropy if encoding fails. */
        gep384_scalarmult_base(point, d);
        err = gep384_tobytes(pk, point);
        crypto_declassify(&err, sizeof err);
    } while (err);

    cleanup(d);
    cleanup(point);
    return 0;
}

int nistp384_dh(unsigned char *k, const unsigned char *pk,
                const unsigned char *sk) {
    unsigned char encoded[nistp384_dh_PUBLICKEYBYTES];
    gep384 point, shared;
    scp384 d;
    int err = -1;

    /* Check the curve equation and the canonical encoding of the peer key. */
    if (gep384_frombytes(point, pk)) goto done;
    fep384_tobytes(encoded, point[0]);
    fep384_tobytes(encoded + sizeof encoded / 2, point[1]);
    if (crypto_verify_96(encoded, pk)) goto done;

    /* Accept only a nonzero private scalar below the group order. */
    err = scp384_frombytes(d, sk);
    crypto_declassify(&err, sizeof err);
    if (err) goto done;

    /* Compute dQ and return its affine X coordinate as the shared secret. */
    gep384_scalarmult(shared, point, d);
    err = gep384_tobytes(encoded, shared);
    crypto_declassify(&err, sizeof err);
    if (err) goto done;

    for (long long i = 0; i < nistp384_dh_BYTES; ++i) k[i] = encoded[i];

done:
    cleanup(d);
    cleanup(shared);
    cleanup(encoded);
    if (err) cleanup_(k, nistp384_dh_BYTES);
    return err;
}

int nistp384_sign(unsigned char *sm, long long *smlen, const unsigned char *m,
                  long long mlen, const unsigned char *sk) {
    unsigned char input[3 * nistp384_sign_SECRETKEYBYTES];
    unsigned char candidate[nistp384_sign_SECRETKEYBYTES];
    unsigned char point[nistp384_sign_PUBLICKEYBYTES];
    scp384 d, z, k, r, s;
    gep384 nonce_point;
    int err;

    *smlen = 0;
    /* check message pointer and length */
    if (!m) return -1;
    if (mlen < 0 || mlen > LLONG_MAX - nistp384_sign_BYTES) return -1;

    /* unpack and validate sk */
    err = scp384_frombytes(d, sk);
    crypto_declassify(&err, sizeof err);
    if (err) {
        cleanup(d);
        return -1;
    }

    /* compute digest = SHA384(m) and z = digest mod n */
    crypto_hash_sha384(input + 2 * nistp384_sign_SECRETKEYBYTES, m, mlen);
    scp384_frombytes(z, input + 2 * nistp384_sign_SECRETKEYBYTES);

    /* compute hashedsk = SHA384(sk || seed_rnd) */
    for (long long i = 0; i < nistp384_sign_SECRETKEYBYTES; ++i)
        input[i] = sk[i];
    randombytes(input + nistp384_sign_SECRETKEYBYTES,
                nistp384_sign_SECRETKEYBYTES);
    crypto_hash_sha384(input, input, 2 * nistp384_sign_SECRETKEYBYTES);

    for (;;) {
        /* compute candidate = SHA384(hashedsk || rnd || digest) */
        randombytes(input + nistp384_sign_SECRETKEYBYTES,
                    nistp384_sign_SECRETKEYBYTES);
        crypto_hash_sha384(candidate, input, sizeof input);

        /* accept only k in [1, n - 1] */
        err = scp384_frombytes(k, candidate);
        crypto_declassify(&err, sizeof err);
        if (err) continue;

        /* compute R = kG and reduce its x-coordinate to r */
        gep384_scalarmult_base(nonce_point, k);
        err = gep384_tobytes(point, nonce_point);
        scp384_frombytes(r, point);

        /* compute s = (z + r * d) * k^(-1) mod n */
        scp384_mul(s, r, d);
        scp384_add(s, s, z);
        scp384_inv(k, k);
        scp384_mul(s, s, k);

        /* retry on point conversion failure or zero r or s */
        err |= (1 + fep384_isnonzero(r)) | (1 + fep384_isnonzero(s));
        crypto_declassify(&err, sizeof err);
        if (!err) break;
    }

    /* copy the message backwards to allow in-place signing */
    unsigned char *message = sm + nistp384_sign_BYTES;
    for (long long i = mlen - 1; i >= 0; --i) message[i] = m[i];

    /* prepend r and s to the message */
    scp384_tobytes(sm, r);
    scp384_tobytes(sm + nistp384_sign_SECRETKEYBYTES, s);
    *smlen = mlen + nistp384_sign_BYTES;

    /* clear temporary signing data */
    cleanup(d);
    cleanup(z);
    cleanup(k);
    cleanup(r);
    cleanup(s);
    cleanup(candidate);
    cleanup(input);
    cleanup(point);
    cleanup(nonce_point);
    return 0;
}

int nistp384_sign_open(unsigned char *m, long long *mlen,
                       const unsigned char *sm, long long smlen,
                       const unsigned char *pk) {
    unsigned char buf[nistp384_sign_PUBLICKEYBYTES];
    gep384 pub, u1, u2;
    scp384 r, s, z, w;

    *mlen = 0;
    /* check signed message length */
    if (smlen < nistp384_sign_BYTES) return -1;
    const unsigned char *message = sm + nistp384_sign_BYTES;
    long long len = smlen - nistp384_sign_BYTES;

    /* unpack r */
    if (scp384_frombytes(r, sm)) return -1;

    /* unpack s */
    if (scp384_frombytes(s, sm + nistp384_sign_SECRETKEYBYTES)) return -1;

    /* unpack pk and check its canonical encoding */
    if (gep384_frombytes(pub, pk)) return -1;
    fep384_tobytes(buf, pub[0]);
    fep384_tobytes(buf + sizeof buf / 2, pub[1]);
    if (crypto_verify_96(buf, pk)) return -1;

    /* compute z = SHA384(m) mod n */
    crypto_hash_sha384(buf, message, len);
    scp384_frombytes(z, buf);

    /* compute w = s^(-1) mod n */
    scp384_inv(w, s);

    /* compute u1 = (z * w)G */
    scp384_mul(z, z, w);
    gep384_scalarmult_base(u1, z);

    /* compute u2 = (r * w)Q */
    scp384_mul(z, r, w);
    gep384_scalarmult(u2, pub, z);

    /* check r against the x-coordinate of u1 + u2 reduced modulo n */
    gep384_add(u1, u1, u2);
    if (gep384_tobytes(buf, u1)) return -1;
    scp384_frombytes(z, buf);
    scp384_tobytes(buf, z);
    if (crypto_verify_48(buf, sm)) return -1;

    /* copy the verified message */
    for (long long i = 0; i < len; ++i) m[i] = message[i];
    *mlen = len;
    return 0;
}
