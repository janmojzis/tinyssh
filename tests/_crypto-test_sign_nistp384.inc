/* ----- sign/nistp384 */
#include <limits.h>
#include "crypto_sign_nistp384.h"

static const char *const sign_nistp384_checksums[] = {
    "90b244722b99006f09815c0e6cc1b7abce53bf608bd10835a8cddb1258c41340",
    "90aa6c05032f2845520c5da01c2d88fbe9aba948b50e50ade6100ffca6c8c709",
};

static const char sign_nistp384_publickey[] =
    "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859"
    "f741e082542a385502f25dbf55296c3a545e3872760ab7"
    "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147c"
    "e9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f";

static void test_sign_nistp384_vector(long long offset) {
    /* ECDSA/SHA-384 signature of "abc" with private scalar 1. */
    static const char signature[] =
        "4880efd7021d3199cb216691e920ddf0539dd6e28a420636"
        "95fc534c448cd472d2c58f96a6cc785c1d97d6023276d2e0"
        "ec23715a9764feb770e8bd74aac6dd78caba362d62c418474"
        "e44144e30b2ecb41843608a942e2d206875607c8cab99d6";
    static const char expected_signature[] =
        "17a60d77b991003f1f6001c8c08c48c6cfb66ac880d72ee7"
        "8f7a9aabf15f4e5cce439d78346222a54249c32f3296824d"
        "f3603d3fb3c06fb4cc2815715c072c5139327bb485d50fd6"
        "29d9c511855fe9c35e7fdc193e98556446c01924ba5afd64";
    static const unsigned char message[] = "abc";
    long long plen = crypto_sign_nistp384_PUBLICKEYBYTES;
    long long slen = crypto_sign_nistp384_SECRETKEYBYTES;
    long long mlen = sizeof message - 1;
    long long clen = crypto_sign_nistp384_BYTES + mlen;
    void *p_storage = callocplus(plen);
    void *s_storage = callocplus(slen);
    void *c_storage = callocplus(clen);
    void *t_storage = callocplus(mlen);
    unsigned char *p = (unsigned char *) aligned(p_storage, plen) + offset;
    unsigned char *s = (unsigned char *) aligned(s_storage, slen) + offset;
    unsigned char *c = (unsigned char *) aligned(c_storage, clen) + offset;
    unsigned char *t = (unsigned char *) aligned(t_storage, mlen) + offset;
    unsigned char expected[crypto_sign_nistp384_BYTES];
    long long signedlen, tlen;

    test_unhex(p, sign_nistp384_publickey, plen);
    test_unhex(c, signature, crypto_sign_nistp384_BYTES);
    memcpy(c + crypto_sign_nistp384_BYTES, message, mlen);
    if (crypto_sign_nistp384_open(t, &tlen, c, clen, p) || tlen != mlen ||
        memcmp(t, message, mlen))
        fail("nistp384 failed to verify the signature\n");
    c[clen - 1] ^= 1;
    if (crypto_sign_nistp384_open(t, &tlen, c, clen, p) != -1 || tlen != 0)
        fail("nistp384 accepted a modified message\n");

    memset(s, 0, slen);
    s[slen - 1] = 1;
    knownrandombytes_clear();
    secret(s, slen);
    memcpy(c, message, mlen);
    int err = crypto_sign_nistp384(c, &signedlen, c, mlen, s);
    knownrandombytes_clear();
    public(&err, sizeof err);
    public(c, clen);
    if (err || signedlen != clen ||
        crypto_sign_nistp384_open(t, &tlen, c, clen, p) || tlen != mlen ||
        memcmp(t, message, mlen)) {
        fail("nistp384 in-place signing failed\n");
        goto cleanup;
    }
    test_unhex(expected, expected_signature, sizeof expected);
    if (memcmp(c, expected, sizeof expected))
        fail("nistp384 signature mismatch for the known entropy input\n");
    if (crypto_sign_nistp384_open(c, &tlen, c, clen, p) || tlen != mlen ||
        memcmp(c, message, mlen))
        fail("nistp384 in-place signature verification failed\n");

cleanup:
    free(t_storage);
    free(c_storage);
    free(s_storage);
    free(p_storage);
}

static void test_sign_nistp384_long_vector(long long offset) {
    /* ECDSA/SHA-384 over bytes 0 through 128 with the initiator
     * key from RFC 5903, section 8.2. The signature is encoded as r || s. */
    static const char publickey[] =
        "667842d7d180ac2cde6f74f37551f55755c7645c20ef73e3"
        "1634fe72b4c55ee6de3ac808acb4bdb4c88732aee95f41aa"
        "9482ed1fc0eeb9cafc4984625ccfc23f65032149e0e144ad"
        "a024181535a0f38eeb9fcff3c2c947dae69b4c634573a81c";
    static const char signature[] =
        "ec12f48949540851af352637f2454dcd9a273c65026fc240"
        "22f33ae31ae2865b9c71a385af66f0628a1bd7d25ffa99fb"
        "b38ab112ddbebf78944551ca493a07c406f9e020842f2d8a"
        "f81031f45633ec49263ae795822018cd2beee3724b3c462f";
    unsigned char message[129];
    long long plen = crypto_sign_nistp384_PUBLICKEYBYTES;
    long long mlen = sizeof message;
    long long clen = crypto_sign_nistp384_BYTES + mlen;
    void *p_storage = callocplus(plen);
    void *c_storage = callocplus(clen);
    void *t_storage = callocplus(mlen);
    unsigned char *p = (unsigned char *) aligned(p_storage, plen) + offset;
    unsigned char *c = (unsigned char *) aligned(c_storage, clen) + offset;
    unsigned char *t = (unsigned char *) aligned(t_storage, mlen) + offset;
    long long tlen;

    for (size_t i = 0; i < sizeof message; ++i) message[i] = (unsigned char) i;
    test_unhex(p, publickey, plen);
    test_unhex(c, signature, crypto_sign_nistp384_BYTES);
    memcpy(c + crypto_sign_nistp384_BYTES, message, mlen);
    if (crypto_sign_nistp384_open(t, &tlen, c, clen, p) || tlen != mlen ||
        memcmp(t, message, mlen))
        fail("nistp384 failed to verify the 129-byte vector\n");

    free(t_storage);
    free(c_storage);
    free(p_storage);
}

static void test_sign_nistp384_series(long long offset, long long loops,
                                      long long maxtest,
                                      const long long *lengths,
                                      const char *expected_checksum) {
    long long plen = crypto_sign_nistp384_PUBLICKEYBYTES;
    long long slen = crypto_sign_nistp384_SECRETKEYBYTES;
    long long cmax = maxtest + crypto_sign_nistp384_BYTES;
    void *p_storage = callocplus(plen);
    void *s_storage = callocplus(slen);
    void *m_storage = callocplus(maxtest);
    void *c_storage = callocplus(cmax);
    void *t_storage = callocplus(maxtest);
    void *p2_storage = callocplus(plen);
    void *s2_storage = callocplus(slen);
    void *m2_storage = callocplus(maxtest);
    void *c2_storage = callocplus(cmax);
    void *t2_storage = callocplus(maxtest);

    unsigned char *p = (unsigned char *) aligned(p_storage, plen) + offset;
    unsigned char *s = (unsigned char *) aligned(s_storage, slen) + offset;
    unsigned char *m = (unsigned char *) aligned(m_storage, maxtest) + offset;
    unsigned char *c = (unsigned char *) aligned(c_storage, cmax) + offset;
    unsigned char *t = (unsigned char *) aligned(t_storage, maxtest) + offset;
    unsigned char *p2 = (unsigned char *) aligned(p2_storage, plen) + offset;
    unsigned char *s2 = (unsigned char *) aligned(s2_storage, slen) + offset;
    unsigned char *m2 = (unsigned char *) aligned(m2_storage, maxtest) + offset;
    unsigned char *c2 = (unsigned char *) aligned(c2_storage, cmax) + offset;
    unsigned char *t2 = (unsigned char *) aligned(t2_storage, maxtest) + offset;

    checksum_clear();
    for (long long loop = 0; loop < loops; ++loop) {
        int result;
        long long mlen =
            lengths ? lengths[loop] : (long long) (myrandom() % (maxtest + 1));
        long long expected_clen = mlen + crypto_sign_nistp384_BYTES;
        long long clen, tlen;

        output_prepare(p2, p, plen);
        output_prepare(s2, s, slen);
        result = crypto_sign_nistp384_keypair(p, s);
        public(&result, sizeof result);
        if (result) {
            fail("nistp384 keypair failed\n");
            break;
        }
        public(p, plen);
        public(s, slen);
        checksum(p, plen);
        checksum(s, slen);
        output_compare(p2, p, plen, "crypto_sign_nistp384_keypair");
        output_compare(s2, s, slen, "crypto_sign_nistp384_keypair");

        output_prepare(c2, c, expected_clen);
        input_prepare(m2, m, mlen);
        memcpy(s2, s, slen);
        double_canary(s2, s, slen);
        secret(m, mlen);
        secret(s, slen);
        result = crypto_sign_nistp384(c, &clen, m, mlen, s);
        public(&result, sizeof result);
        public(s, slen);
        public(m, mlen);
        if (result || clen != expected_clen) {
            fail("nistp384 signing failed for message length %lld\n", mlen);
            break;
        }
        public(c, clen);
        checksum(c, clen);
        input_compare(m2, m, mlen, "crypto_sign_nistp384");
        input_compare(s2, s, slen, "crypto_sign_nistp384");
        output_compare(c2, c, clen, "crypto_sign_nistp384");

        output_prepare(t2, t, mlen);
        memcpy(c2, c, clen);
        double_canary(c2, c, clen);
        memcpy(p2, p, plen);
        double_canary(p2, p, plen);
        if (crypto_sign_nistp384_open(t, &tlen, c, clen, p) != 0 ||
            tlen != mlen || memcmp(t, m2, mlen) != 0) {
            fail("nistp384 signature round trip failed for message length "
                 "%lld\n",
                 mlen);
            break;
        }
        checksum(t, tlen);
        input_compare(c2, c, clen, "crypto_sign_nistp384_open");
        input_compare(p2, p, plen, "crypto_sign_nistp384_open");
        output_compare(t2, t, mlen, "crypto_sign_nistp384_open");

        if (crypto_sign_nistp384_open(c2, &tlen, c2, clen, p) != 0 ||
            tlen != mlen || memcmp(c2, m2, mlen) != 0)
            fail("nistp384 in-place verification failed for length %lld\n",
                 mlen);
        if (memcmp(c2 + mlen, c + mlen, clen - mlen))
            fail("nistp384 in-place verification overwrites the signed "
                 "message tail at length %lld\n",
                 mlen);
        output_compare(c, c2, clen,
                       "crypto_sign_nistp384_open with c=t overlap");
        input_compare(p2, p, plen,
                      "crypto_sign_nistp384_open with c=t overlap");

        size_t changed = lengths ? 0 : myrandom() % clen;
        c[changed] ^= 1;
        tlen = 1;
        if (crypto_sign_nistp384_open(t, &tlen, c, clen, p) != -1 || tlen != 0)
            fail("nistp384 accepted a modified signature\n");

        if (lengths && loop == 0) {
            clen = 1;
            if (crypto_sign_nistp384(c, &clen, m, -1, s) != -1 || clen != 0)
                fail("failure: crypto_sign_nistp384 accepted a negative "
                     "length\n");
            clen = 1;
            if (crypto_sign_nistp384(c, &clen, m, LLONG_MAX, s) != -1 ||
                clen != 0)
                fail("failure: crypto_sign_nistp384 accepted an overflowing "
                     "length\n");
            tlen = 1;
            if (crypto_sign_nistp384_open(t, &tlen, c, -1, p) != -1 ||
                tlen != 0)
                fail("failure: crypto_sign_nistp384_open accepted a negative "
                     "length\n");
            tlen = 1;
            if (crypto_sign_nistp384_open(
                    t, &tlen, c, crypto_sign_nistp384_BYTES - 1, p) != -1 ||
                tlen != 0)
                fail("failure: crypto_sign_nistp384_open accepted a truncated "
                     "signature\n");
        }

        if (lengths) continue;
        c[changed] ^= 1;
        memcpy(c2, c, clen);
        double_canary(c2, c, clen);
        long long overlap_len = mlen > plen ? mlen : plen;
        memcpy(t, p, plen);
        double_canary(t2, t, overlap_len);
        if (crypto_sign_nistp384_open(t, &tlen, c, clen, t) != 0 ||
            tlen != mlen || memcmp(t, m2, mlen) != 0)
            fail("nistp384 public key overlap failed for length %lld\n", mlen);
        if (mlen < plen && memcmp(t + mlen, p + mlen, plen - mlen))
            fail("nistp384 public key overlap overwrites the key tail at "
                 "length %lld\n",
                 mlen);
        output_compare(t2, t, overlap_len,
                       "crypto_sign_nistp384_open with p=t overlap");
        input_compare(c2, c, clen,
                      "crypto_sign_nistp384_open with p=t overlap");

        output_prepare(c, c2, expected_clen);
        memcpy(c2, m2, mlen);
        secret(c2, mlen);
        secret(s, slen);
        result = crypto_sign_nistp384(c2, &clen, c2, mlen, s);
        public(&result, sizeof result);
        public(s, slen);
        if (result || clen != expected_clen) {
            fail("nistp384 in-place signing failed for length %lld\n", mlen);
            break;
        }
        public(c2, clen);
        input_compare(s2, s, slen, "crypto_sign_nistp384 with c=m overlap");
        output_compare(c, c2, clen, "crypto_sign_nistp384 with c=m overlap");
        if (crypto_sign_nistp384_open(t, &tlen, c2, clen, p) != 0 ||
            tlen != mlen || memcmp(t, m2, mlen) != 0)
            fail("nistp384 in-place signature mismatch for length %lld\n",
                 mlen);
    }
    checksum_expected(expected_checksum);
    knownrandombytes_clear();
    free(t2_storage);
    free(c2_storage);
    free(m2_storage);
    free(s2_storage);
    free(p2_storage);
    free(t_storage);
    free(c_storage);
    free(m_storage);
    free(s_storage);
    free(p_storage);
}

static void test_sign_nistp384_impl(long long offset) {
    static const long long lengths[] = {0, 1, 111, 112, 127, 128, 129, 4096};
    static const char boundary_checksum[] =
        "6feb0bd3115226c3c08213b549ddb313afc90ae51944974c7c4726cb7585be2f";

    test_sign_nistp384_vector(offset);
    test_sign_nistp384_long_vector(offset);
    test_sign_nistp384_series(offset, sizeof lengths / sizeof lengths[0], 4096,
                              lengths, boundary_checksum);

    for (long long checksumbig = 0; checksumbig < 2; ++checksumbig) {
        long long loops = checksumbig ? 64 : 8;
        long long maxtest = checksumbig ? 4096 : 128;

        if (checksumbig && valgrind) break;
        test_sign_nistp384_series(offset, loops, maxtest, NULL,
                                  sign_nistp384_checksums[checksumbig]);
    }
}

static void test_sign_nistp384(void) {
    if (targeto && strcmp(targeto, "sign")) return;
    if (targetp && strcmp(targetp, "nistp384")) return;

    for (long long offset = 0; offset < 2; ++offset) {
        if (targetoffset && atol(targetoffset) != offset) continue;
        if (offset && valgrind) break;
        printf("sign_nistp384 offset %lld\n", offset);
        forked(test_sign_nistp384_impl, offset);
    }
}
