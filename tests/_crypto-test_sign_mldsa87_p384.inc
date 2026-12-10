#include <limits.h>

#include "sshcrypto.h"
#include "crypto_xof_shake256.h"

struct mldsa87_codec {
    long long bytes;
    void (*put)(struct buf *, const unsigned char *);
    int (*parse)(unsigned char *, const unsigned char *, long long);
    const char *put_name, *parse_name;
};

static const struct mldsa87_codec pk_codec = {
    sshcrypto_MLDSA87_P384_PUBLICKEYBYTES, mldsa87_p384_putsignpk,
    mldsa87_p384_parsesignpk, "mldsa87_p384_putsignpk",
    "mldsa87_p384_parsesignpk"};

static const struct mldsa87_codec sig_codec = {
    sshcrypto_MLDSA87_P384_BYTES, mldsa87_p384_putsignature,
    mldsa87_p384_parsesignature, "mldsa87_p384_putsignature",
    "mldsa87_p384_parsesignature"};

enum mldsa87_operation { MLDSA_PUT, MLDSA_PARSE };

/* Keep canaries off the original vector, including the message after sm. */
static long long test_mldsa87_codec(const struct mldsa87_codec *codec,
                                    long long offset, enum mldsa87_operation op,
                                    unsigned char *out, long long outlen,
                                    const unsigned char *in, long long inlen) {
    void *x_storage = callocplus(inlen);
    void *x2_storage = callocplus(inlen);
    void *y_storage = callocplus(outlen);
    void *y2_storage = callocplus(outlen);
    unsigned char *x = (unsigned char *) aligned(x_storage, inlen) + offset;
    unsigned char *x2 = (unsigned char *) aligned(x2_storage, inlen) + offset;
    unsigned char *y = (unsigned char *) aligned(y_storage, outlen) + offset;
    unsigned char *y2 = (unsigned char *) aligned(y2_storage, outlen) + offset;
    const char *name = op == MLDSA_PARSE ? codec->parse_name : codec->put_name;
    long long result;

    memcpy(x, in, inlen);
    memcpy(x2, in, inlen);
    double_canary(x2, x, inlen);
    output_prepare(y2, y, outlen);
    if (op == MLDSA_PARSE) {
        result = codec->parse(y, x, inlen);
        if (result) memcpy(out, y, outlen);
    }
    else {
        struct buf blob = {y, 0, outlen};
        codec->put(&blob, x);
        if (blob.len < 4 || blob.len > outlen) {
            fail("%s returned an invalid length %lld\n", name, blob.len);
            exit(100);
        }
        if (!valgrind && memcmp(y + blob.len, y2 + blob.len, outlen - blob.len))
            fail("%s writes past the encoded blob\n", name);
        result = blob.len;
        memcpy(out, y, blob.len);
    }
    input_compare(x2, x, inlen, name);
    output_compare(y2, y, outlen, name);
    free(y2_storage);
    free(y_storage);
    free(x2_storage);
    free(x_storage);
    return result;
}

static void test_sign_mldsa87_p384_vector(long long offset) {
    /* Public-key example and SHA-256 SSHFP from
     * draft-ietf-sshm-composite-sigs-01. */
    static const unsigned char seed_input[] =
        "We have time to grow old. The air is full of our cries";
    /* The draft uses the last 48 seed bytes directly as its P-384 scalar. */
    static const char draft_p384_pk[] =
        "140e8b240a044886ae4e9704dac6be8c8da605ce962639186"
        "68e5a63a112e09b1286f82e2679018996c6a7bbcf4e31b86b"
        "4808e8a7e95a794ac62d758e3f2bef36d576dea502968cd52"
        "76aa48e4a44e90fef7b3f172af030b8f399a045b22d69";
    static const unsigned char fingerprint[crypto_hash_sha256_BYTES] = {
        0xdb, 0x7f, 0xee, 0xc1, 0x02, 0xec, 0x9b, 0xad,
        0x80, 0x5f, 0x2a, 0x06, 0x80, 0x69, 0xc5, 0xa3,
        0x24, 0xab, 0x92, 0x8e, 0x9b, 0xca, 0x04, 0xce,
        0x20, 0xc4, 0x74, 0x2c, 0x9b, 0x89, 0x3c, 0xdd,
    };
    /* ECDSA signature hash for the hashed private scalar, with seed entropy
     * 0x20..0x4f and per-attempt entropy 0x50..0x7f. */
    static const unsigned char p384_signature_hash[crypto_hash_sha256_BYTES] = {
        0x26, 0x3c, 0xe0, 0x8e, 0xb1, 0xbb, 0xa6, 0xd4,
        0x54, 0xf7, 0xf1, 0x24, 0x11, 0xbb, 0xbb, 0x5e,
        0x40, 0xa0, 0x70, 0x73, 0x23, 0xf2, 0x32, 0x85,
        0xe2, 0xbc, 0x5f, 0x10, 0x33, 0x27, 0xd8, 0xd7,
    };
    enum { SIGNATURE_BYTES = sshcrypto_MLDSA87_P384_BYTES };
    unsigned char pk[sshcrypto_MLDSA87_P384_PUBLICKEYBYTES];
    unsigned char sk[sshcrypto_MLDSA87_P384_SECRETKEYBYTES];
    /* A longer payload makes the source and destination overlap in place. */
    unsigned char message[SIGNATURE_BYTES + 1] = "hybrid signature";
    unsigned char sm[SIGNATURE_BYTES + sizeof message];
    unsigned char opened[sizeof sm];
    unsigned char raw_pk[sizeof pk], raw_sig[SIGNATURE_BYTES];
    unsigned char wire[SIGNATURE_BYTES + 128];
    unsigned char hash[crypto_hash_sha256_BYTES];
    long long wirelen;
    long long mlen = sizeof message, smlen, opened_len;

    knownrandombytes_clear();
    crypto_xof_shake256(knownrandombytes_r, sizeof sk, seed_input,
                        sizeof seed_input - 1);
    knownrandombytes_pos = 0;
    if (mldsa87_p384_keypair(pk, sk) != 0) {
        fail("mldsa87-p384 key generation failed\n");
        return;
    }

    smlen = 1;
    if (mldsa87_p384_sign(sm, &smlen, message, -1, sk) != -1 || smlen != 0)
        fail("mldsa87-p384 accepted a negative message length\n");
    smlen = 1;
    if (mldsa87_p384_sign(sm, &smlen, message, LLONG_MAX, sk) != -1 ||
        smlen != 0)
        fail("mldsa87-p384 accepted an overflowing message length\n");
    opened_len = 1;
    if (mldsa87_p384_open(opened, &opened_len, sm, -1, pk) != -1 ||
        opened_len != 0)
        fail("mldsa87-p384 accepted a negative signed message length\n");

    for (long long i = 0; i < (long long) sizeof knownrandombytes_r; ++i)
        knownrandombytes_r[i] = (unsigned char) i;
    knownrandombytes_pos = 0;
    secret(message, mlen);
    memcpy(sm, message, mlen);
    if (mldsa87_p384_sign(sm, &smlen, sm, mlen, sk) != 0 ||
        smlen != sizeof sm) {
        fail("mldsa87-p384 signing failed\n");
        return;
    }
    knownrandombytes_clear();
    crypto_hash_sha256(hash, sm + crypto_sign_mldsa87raw_BYTES,
                        crypto_sign_nistp384_BYTES);
    if (memcmp(hash, p384_signature_hash, sizeof hash) != 0)
        fail("mldsa87-p384 signature differs from the P-384 nonce vector\n");

    for (int i = 0; i < crypto_sign_mldsa87raw_PUBLICKEYBYTES; ++i)
        raw_pk[i] = pk[i];
    test_unhex(raw_pk + crypto_sign_mldsa87raw_PUBLICKEYBYTES, draft_p384_pk,
               crypto_sign_nistp384_PUBLICKEYBYTES);
    wirelen = test_mldsa87_codec(&pk_codec, offset, MLDSA_PUT, wire,
                                 sizeof wire, raw_pk, pk_codec.bytes);
    crypto_hash_sha256(hash, wire + 4, wirelen - 4);
    if (memcmp(hash, fingerprint, sizeof fingerprint) != 0)
        fail("mldsa87-p384 public key differs from the SSH draft example\n");
    wirelen = test_mldsa87_codec(&pk_codec, offset, MLDSA_PUT, wire,
                                 sizeof wire, pk, pk_codec.bytes);
    if (!test_mldsa87_codec(&pk_codec, offset, MLDSA_PARSE, raw_pk,
                            sizeof raw_pk, wire + 4, wirelen - 4) ||
        memcmp(raw_pk, pk, sizeof pk) != 0)
        fail("mldsa87-p384 public key wire round trip failed\n");
    long long point_prefix = wirelen - crypto_sign_nistp384_PUBLICKEYBYTES - 1;
    wire[point_prefix] = 2;
    if (test_mldsa87_codec(&pk_codec, offset, MLDSA_PARSE, raw_pk,
                           sizeof raw_pk, wire + 4, wirelen - 4))
        fail("mldsa87-p384 accepted a compressed point tag\n");
    wirelen = test_mldsa87_codec(&sig_codec, offset, MLDSA_PUT, wire,
                                 sizeof wire, sm, sig_codec.bytes);
    if (!test_mldsa87_codec(&sig_codec, offset, MLDSA_PARSE, raw_sig,
                            sizeof raw_sig, wire + 4, wirelen - 4) ||
        memcmp(raw_sig, sm, SIGNATURE_BYTES) != 0)
        fail("mldsa87-p384 signature wire round trip failed\n");
    if (test_mldsa87_codec(&sig_codec, offset, MLDSA_PARSE, raw_sig,
                           sizeof raw_sig, wire + 4, wirelen - 5))
        fail("mldsa87-p384 accepted a truncated SSH signature\n");
    /* The first mpint starts after the SSH strings and the ML-DSA signature. */
    long long r = 12 + sizeof sshcrypto_MLDSA87_P384_NAME - 1 +
                  crypto_sign_mldsa87raw_BYTES;
    wire[r + 4] |= 0x80;
    if (test_mldsa87_codec(&sig_codec, offset, MLDSA_PARSE, raw_sig,
                           sizeof raw_sig, wire + 4, wirelen - 4))
        fail("mldsa87-p384 accepted a negative ECDSA scalar\n");

    /* Verification receives the public SSH transcript. */
    public(sm + SIGNATURE_BYTES, mlen);
    if (mldsa87_p384_open(opened, &opened_len, sm, smlen, pk) != 0 ||
        opened_len != mlen) {
        fail("mldsa87-p384 verification failed\n");
        return;
    }
    public(message, mlen);
    public(opened, mlen);
    if (memcmp(opened, message, mlen) != 0)
        fail("mldsa87-p384 open changed the message\n");

    const long long offsets[] = {0, crypto_sign_mldsa87raw_BYTES,
                                 SIGNATURE_BYTES};
    const long long num_offsets = sizeof offsets / sizeof offsets[0];
    for (long long i = 0; i < num_offsets; ++i) {
        sm[offsets[i]] ^= 1;
        if (mldsa87_p384_open(opened, &opened_len, sm, smlen, pk) != -1 ||
            opened_len != 0)
            fail("mldsa87-p384 accepted a change at byte %lld\n", offsets[i]);
        sm[offsets[i]] ^= 1;
    }

    if (mldsa87_p384_open(sm, &opened_len, sm, smlen, pk) != 0 ||
        opened_len != mlen) {
        fail("mldsa87-p384 in-place open failed\n");
        return;
    }
    public(sm, mlen);
    if (memcmp(sm, message, mlen) != 0)
        fail("mldsa87-p384 in-place open changed the message\n");

    if (mldsa87_p384_sign(sm, &smlen, NULL, 0, sk) != 0 ||
        smlen != SIGNATURE_BYTES ||
        mldsa87_p384_open(sm, &opened_len, sm, smlen, pk) != 0 ||
        opened_len != 0)
        fail("mldsa87-p384 failed with an empty message\n");
}

static void test_mldsa87_p384_scalars(long long offset) {
    unsigned char sig[sshcrypto_MLDSA87_P384_BYTES] = {0};
    unsigned char parsed[sizeof sig], wire[sizeof sig + 128];
    long long len;

    /* r = 127, s = 128. Only s needs a leading sign byte. */
    sig[sizeof sig - crypto_sign_nistp384_BYTES / 2 - 1] = 0x7f;
    sig[sizeof sig - 1] = 0x80;
    len = test_mldsa87_codec(&sig_codec, offset, MLDSA_PUT, wire,
                             sizeof wire, sig, sizeof sig);
    if (!test_mldsa87_codec(&sig_codec, offset, MLDSA_PARSE, parsed,
                            sizeof parsed, wire + 4, len - 4) ||
        memcmp(parsed, sig, sizeof sig))
        fail("mldsa87-p384 short scalar round trip failed\n");

    /* Keep the blob length intact while changing the final mpint length. */
    wire[len - 3] = 3;
    if (test_mldsa87_codec(&sig_codec, offset, MLDSA_PARSE, parsed,
                           sizeof parsed, wire + 4, len - 4))
        fail("mldsa87-p384 accepted a truncated second scalar\n");
    wire[len - 3] = 2;
    wire[len - 1] = 0x7f;
    if (test_mldsa87_codec(&sig_codec, offset, MLDSA_PARSE, parsed,
                           sizeof parsed, wire + 4, len - 4))
        fail("mldsa87-p384 accepted a redundant sign byte\n");
}

static void test_sign_mldsa87_p384_impl(long long offset) {
    static const struct mldsa87_test test = {
        "mldsa87-p384",
        sshcrypto_MLDSA87_P384_PUBLICKEYBYTES,
        sshcrypto_MLDSA87_P384_SECRETKEYBYTES,
        sshcrypto_MLDSA87_P384_BYTES,
        0,
        mldsa87_p384_keypair,
        mldsa87_p384_sign,
        mldsa87_p384_open,
        {
            "e9c62fd68db08f74b5ae995dc886e8eee6d915285058f598421cc161a372a8ca",
            "faf03744a943bf2d0eb53b706433b8734fb5faba788f95f9136869d4f02faa1b",
            "5d487ca47c5270f43d7170c4b34ce4788b57316d093251886d058e883bbaa18a",
            "bdfb92ba5c38b570092cf1775cf450ff8291d6eb53bf7aee3efc1cf5b2941262",
        },
    };
    test_sign_mldsa87_p384_vector(offset);
    test_mldsa87_p384_scalars(offset);
    test_sign_mldsa87_impl(&test, offset);
}

static void test_sign_mldsa87_p384(void) {
    test_sign_mldsa87("mldsa87-p384", test_sign_mldsa87_p384_impl);
}
