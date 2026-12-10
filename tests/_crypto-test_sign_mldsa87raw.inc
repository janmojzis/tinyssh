#include "crypto_sign_mldsa87raw.h"

static void test_sign_mldsa87raw_vector(void) {
    /* NIST ACVP ML-DSA-keyGen-FIPS204, case 51, ACVP-Server c719d09. */
    static const unsigned char seed[crypto_sign_mldsa87raw_SECRETKEYBYTES] = {
        0x89, 0x98, 0xd2, 0x4a, 0xc3, 0xc5, 0xbc, 0x14,
        0xf7, 0xa8, 0x82, 0xdb, 0x26, 0x4a, 0xd1, 0x48,
        0xbd, 0xa1, 0x9c, 0xa0, 0x24, 0x5b, 0x5f, 0xf3,
        0x61, 0x9c, 0x23, 0x88, 0x6e, 0xaa, 0xe8, 0xe8,
    };
    static const unsigned char expected_pk_hash[crypto_hash_sha256_BYTES] = {
        0x50, 0xfd, 0x0c, 0xb1, 0xbd, 0xce, 0xc5, 0xdb,
        0x75, 0x09, 0x8c, 0x5a, 0xcf, 0xd1, 0x40, 0xcd,
        0x0c, 0xf0, 0x9e, 0xba, 0xe8, 0x9b, 0x76, 0x1f,
        0xab, 0x69, 0x9e, 0x54, 0x9b, 0x81, 0xf8, 0xef,
    };
    /* OpenSSL 3.5.7 with an empty context and 32 bytes of 0xa5 as test entropy. */
    static const unsigned char expected_sig_hash[crypto_hash_sha256_BYTES] = {
        0x86, 0x7c, 0xb0, 0x0e, 0x10, 0x2c, 0xb3, 0x8c,
        0x22, 0x1d, 0xfe, 0x82, 0xb5, 0x40, 0xc1, 0xd2,
        0xde, 0x8c, 0xec, 0x63, 0x14, 0xd7, 0xf7, 0xeb,
        0x9a, 0x5e, 0x70, 0xb3, 0x55, 0x38, 0xeb, 0x01,
    };
    enum { SIGNATURE_BYTES = crypto_sign_mldsa87raw_BYTES };
    unsigned char message[] = "\0\0sample";
    unsigned char pk[crypto_sign_mldsa87raw_PUBLICKEYBYTES];
    unsigned char sk[crypto_sign_mldsa87raw_SECRETKEYBYTES];
    unsigned char sm[SIGNATURE_BYTES + sizeof message - 1];
    unsigned char second[sizeof sm], opened[sizeof sm];
    unsigned char digest[crypto_hash_sha256_BYTES];
    long long mlen = sizeof message - 1, smlen, secondlen, openedlen;

    knownrandombytes_clear();
    memcpy(knownrandombytes_r, seed, sizeof seed);
    knownrandombytes_pos = 0;
    if (crypto_sign_mldsa87raw_keypair(pk, sk) != 0) {
        fail("mldsa87raw key generation failed\n");
        return;
    }
    public(pk, sizeof pk);
    public(sk, sizeof sk);
    crypto_hash_sha256(digest, pk, sizeof pk);
    if (memcmp(sk, seed, sizeof sk) != 0 ||
        memcmp(digest, expected_pk_hash, sizeof digest) != 0)
        fail("mldsa87raw key generation differs from NIST ACVP\n");

    knownrandombytes_clear();
    memset(knownrandombytes_r, 0xa5, 32);
    memset(knownrandombytes_r + 32, 0x5a, 32);
    knownrandombytes_pos = 0;
    secret(sk, sizeof sk);
    secret(message, mlen);
    memcpy(second, message, mlen);
    if (crypto_sign_mldsa87raw(sm, &smlen, message, mlen, sk) != 0 ||
        crypto_sign_mldsa87raw(second, &secondlen, second, mlen, sk) != 0 ||
        smlen != sizeof sm || secondlen != sizeof second) {
        fail("mldsa87raw signing failed\n");
        return;
    }
    crypto_hash_sha256(digest, sm, SIGNATURE_BYTES);
    if (memcmp(digest, expected_sig_hash, sizeof digest) != 0)
        fail("mldsa87raw signature differs from OpenSSL\n");
    if (memcmp(sm, second, SIGNATURE_BYTES) == 0)
        fail("mldsa87raw produced identical signatures with different randomness\n");

    if (crypto_sign_mldsa87raw_open(opened, &openedlen, sm, smlen, pk) != 0 ||
        openedlen != mlen) {
        fail("mldsa87raw opening failed\n");
        return;
    }
    if (crypto_sign_mldsa87raw_open(second, &openedlen, second, secondlen, pk) != 0 ||
        openedlen != mlen) {
        fail("mldsa87raw in-place opening failed\n");
        return;
    }
    public(message, mlen);
    public(opened, mlen);
    public(second, mlen);
    if (memcmp(opened, message, mlen) != 0 || memcmp(second, message, mlen) != 0)
        fail("mldsa87raw opening changed the message\n");

    if (crypto_sign_mldsa87raw_open(opened, &openedlen, sm, smlen - 1, pk) != -1 ||
        openedlen != 0 ||
        crypto_sign_mldsa87raw_open(opened, &openedlen, sm, SIGNATURE_BYTES - 1,
                                 pk) != -1 ||
        openedlen != 0)
        fail("mldsa87raw accepted a truncated input\n");

    sm[SIGNATURE_BYTES] ^= 1;
    if (crypto_sign_mldsa87raw_open(opened, &openedlen, sm, smlen, pk) != -1 ||
        openedlen != 0)
        fail("mldsa87raw accepted a modified message\n");
    sm[SIGNATURE_BYTES] ^= 1;

    sm[0] ^= 1;
    if (crypto_sign_mldsa87raw_open(opened, &openedlen, sm, smlen, pk) != -1 ||
        openedlen != 0)
        fail("mldsa87raw accepted a modified challenge\n");
    sm[0] ^= 1;

    /* Last eight signature bytes count the hint indices. There are 75 slots. */
    sm[SIGNATURE_BYTES - 8] = 76;
    if (crypto_sign_mldsa87raw_open(sm, &openedlen, sm, smlen, pk) != -1 ||
        openedlen != 0)
        fail("mldsa87raw accepted an invalid hint count\n");

    if (crypto_sign_mldsa87raw(sm, &smlen, NULL, 0, sk) != 0 ||
        smlen != SIGNATURE_BYTES ||
        crypto_sign_mldsa87raw_open(sm, &openedlen, sm, smlen, pk) != 0 ||
        openedlen != 0)
        fail("mldsa87raw failed with an empty message\n");
}

static void test_sign_mldsa87raw_impl(long long offset) {
    static const struct mldsa87_test test = {
        "mldsa87raw",
        crypto_sign_mldsa87raw_PUBLICKEYBYTES,
        crypto_sign_mldsa87raw_SECRETKEYBYTES,
        crypto_sign_mldsa87raw_BYTES,
        1,
        crypto_sign_mldsa87raw_keypair,
        crypto_sign_mldsa87raw,
        crypto_sign_mldsa87raw_open,
        {
            "f4871dae8db186adebcad296b1bb80d7dd4c31473db7e8323d5ee650e8fdd14b",
            "0dc2f6fffdb3dc034d6e8d09fa2a84f5bae2b0c7aed2c5a149a2f4ac451d4193",
            "f83a2bffeaf26dbe51371a69611d7ecaf5845d128f4bf0d044f5da63dafbe278",
            "809500c18e70bd31cef2e4d40a440acb842dc9b32a59f83fdbff99cb430c9cea",
        },
    };
    test_sign_mldsa87raw_vector();
    test_sign_mldsa87_impl(&test, offset);
}

static void test_sign_mldsa87raw(void) {
    test_sign_mldsa87("mldsa87raw", test_sign_mldsa87raw_impl);
}
