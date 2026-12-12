/* ----- dh/nistp384, derived from supercop/crypto_dh/try.c */
#include "crypto_dh_nistp384.h"
#include "crypto_verify_48.h"
#include "crypto_verify_96.h"
#include "gep384.h"
#include "scp384.h"

static const char *const dh_nistp384_checksums[] = {
    "b4290f3790233fd0fb000d9f0bc3c4c0dd2200f1ac81eedfc217fe83530682df",
    "ac5a5ddb4228200342cd864795678430b67a3142244f1c01faa6092c668718df",
};

static const char p384_generator[] =
    "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859"
    "f741e082542a385502f25dbf55296c3a545e3872760ab7"
    "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147c"
    "e9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f";

static const char p384_order[] =
    "ffffffffffffffffffffffffffffffffffffffffffffffff"
    "c7634d81f4372ddf581a0db248b0a77aecec196accc52973";

static void test_p384_arithmetic(void) {
    unsigned char modulus[48];
    fep384 a, b, zero = {0}, one = {1};

    /* The field modulus ends in ff, so decrementing its last byte gives p-1. */
    test_unhex(modulus,
               "ffffffffffffffffffffffffffffffffffffffffffffffff"
               "fffffffffffffffeffffffff0000000000000000ffffffff",
               sizeof modulus);
    fep384_frombytes(a, modulus);
    if (memcmp(a, zero, sizeof a)) fail("fep384 did not reduce p to zero\n");
    --modulus[47];
    fep384_frombytes(a, modulus);
    fep384_add(b, a, one);
    if (memcmp(b, zero, sizeof b)) fail("fep384 (p-1)+1 mismatch\n");
    fep384_sq(b, a);
    if (memcmp(b, one, sizeof b)) fail("fep384 (p-1)^2 mismatch\n");
    fep384_sub(a, zero, one);
    fep384_inv(b, a);
    fep384_mul(b, b, a);
    if (memcmp(b, one, sizeof b)) fail("fep384 inverse mismatch\n");

    test_unhex(modulus, p384_order, sizeof modulus);
    if (scp384_frombytes(a, modulus) != -1 || memcmp(a, zero, sizeof a))
        fail("scp384 did not reject and reduce n\n");
    --modulus[47];
    if (scp384_frombytes(a, modulus)) fail("scp384 rejected n-1\n");
    scp384_add(b, a, one);
    if (memcmp(b, zero, sizeof b)) fail("scp384 (n-1)+1 mismatch\n");
    scp384_mul(b, a, a);
    if (memcmp(b, one, sizeof b)) fail("scp384 (n-1)^2 mismatch\n");
    scp384_add(a, a, a);
    scp384_inv(b, a);
    scp384_mul(b, b, a);
    if (memcmp(b, one, sizeof b)) fail("scp384 inverse mismatch\n");
}

/* 16G */
static const char p384_point16[] =
    "d5d89c3b5282369c5fbd88e2b231511a6b80dff0e5152cf6"
    "a464fa9428a8583bac8ebc773d157811a462b892401dafcfd"
    "815229de12906d241816d5e9a9448f1d41d4fc40e2a3bdb9"
    "caba57e440a7abad1210cb8f49bf2236822b755ebab3673";

static void test_p384_group(void) {
    unsigned char encoded[96], expected[96], order_plus_16[48];
    gep384 g, p, before;
    scp384 scalar = {16}, zero = {0};

    test_unhex(encoded, p384_generator, sizeof encoded);
    if (gep384_frombytes(g, encoded)) {
        fail("gep384 rejected the generator\n");
        return;
    }
    test_unhex(expected, p384_point16, sizeof expected);
    gep384_scalarmult_base(p, scalar);
    memcpy(before, p, sizeof before);
    if (gep384_tobytes(encoded, p) || memcmp(encoded, expected, sizeof encoded))
        fail("gep384 base multiplication mismatch for 16G\n");
    if (memcmp(before, p, sizeof before))
        fail("gep384 serialization changed the input point\n");
    gep384_scalarmult(p, g, scalar);
    if (gep384_tobytes(encoded, p) || memcmp(encoded, expected, sizeof encoded))
        fail("gep384 general multiplication mismatch for 16G\n");
    for (int i = 0; i < 4; ++i) gep384_add(g, g, g);
    if (gep384_tobytes(encoded, g) || memcmp(encoded, expected, sizeof encoded))
        fail("gep384 doubling mismatch for 16G\n");
    gep384_scalarmult_base(p, zero);
    memcpy(before, p, sizeof before);
    if (!gep384_tobytes(encoded, p))
        fail("gep384 serialized the point at infinity\n");
    if (memcmp(before, p, sizeof before))
        fail("gep384 serialization changed the point at infinity\n");

    test_unhex(order_plus_16, p384_order, sizeof order_plus_16);
    order_plus_16[47] += 16;
    if (scp384_frombytes(scalar, order_plus_16) != -1)
        fail("scp384 accepted n+16 as canonical\n");
    gep384_scalarmult_base(p, scalar);
    if (gep384_tobytes(encoded, p) || memcmp(encoded, expected, sizeof encoded))
        fail("gep384 (n+16)G mismatch\n");
}

static void test_dh_nistp384_vectors(unsigned char *sk, unsigned char *peer_sk,
                                     unsigned char *pk, unsigned char *peer_pk,
                                     unsigned char *shared) {
    /* SHA-384 of 48 zero bytes and the corresponding public key. */
    static const char expected_scalar[] =
        "8f0d145c0368ad6b70be22e41c400eea91b971d96ba220fe"
        "c9fae25a58dffdaaf72dbe8f6783d55128c9df4efaf6f8a7";
    static const char expected_point[] =
        "defd50760e4a0ec07e0b3cfaeeb33ced5acccf4a899402a4"
        "5e256a973ddf63de06d340f7c6498bef8894bb973af7d227"
        "1250ee79f9f77797d128e26eb66e8076ff2fa6a06d7afcf5"
        "cb1586d2f41166d3b0c4ef950251b859feeb8293a191abab";
    enum {
        SECRETKEY_BYTES = crypto_dh_nistp384_SECRETKEYBYTES,
        PUBLICKEY_BYTES = crypto_dh_nistp384_PUBLICKEYBYTES,
        SHARED_BYTES = crypto_dh_nistp384_BYTES,
    };
    unsigned char expected_sk[SECRETKEY_BYTES], expected[PUBLICKEY_BYTES];
    static const unsigned char zero_point[PUBLICKEY_BYTES] = {0};
    static const unsigned char zero_secret[SHARED_BYTES] = {0};

    knownrandombytes_clear();
    knownrandombytes_pos = 0;
    int err = crypto_dh_nistp384_keypair(pk, sk);
    unsigned long long consumed = knownrandombytes_pos;
    knownrandombytes_clear();
    if (err || consumed != SECRETKEY_BYTES) {
        fail("nistp384 keypair failed for the known entropy input\n");
        return;
    }
    public(sk, SECRETKEY_BYTES);
    public(pk, PUBLICKEY_BYTES);
    test_unhex(expected_sk, expected_scalar, sizeof expected_sk);
    test_unhex(expected, expected_point, sizeof expected);
    if (crypto_verify_48(sk, expected_sk))
        fail("nistp384 keypair did not hash the sampled scalar\n");
    if (crypto_verify_96(pk, expected))
        fail("nistp384 keypair did not generate the expected public key\n");

    test_unhex(peer_pk, p384_generator, PUBLICKEY_BYTES);
    secret(sk, SECRETKEY_BYTES);
    err = crypto_dh_nistp384(shared, peer_pk, sk);
    public(shared, SHARED_BYTES);
    if (err || crypto_verify_48(shared, expected))
        fail("nistp384 shared secret mismatch for dG\n");

    memset(peer_sk, 0, SECRETKEY_BYTES);
    peer_sk[SECRETKEY_BYTES - 1] = 1;
    secret(peer_sk, SECRETKEY_BYTES);
    err = crypto_dh_nistp384(shared, pk, peer_sk);
    public(shared, SHARED_BYTES);
    if (err || crypto_verify_48(shared, expected))
        fail("nistp384 shared secret mismatch for peer scalar 1\n");

    err = crypto_dh_nistp384(pk, pk, peer_sk);
    public(pk, SHARED_BYTES);
    if (err || crypto_verify_48(pk, expected))
        fail("nistp384 shared secret mismatch with overlapping public key\n");

    if (crypto_dh_nistp384(shared, zero_point, sk) != -1 ||
        crypto_verify_48(shared, zero_secret))
        fail("nistp384 did not reject an off-curve point and clear the "
             "secret\n");

    memset(sk, 0, SECRETKEY_BYTES);
    shared[0] = 1;
    if (crypto_dh_nistp384(shared, peer_pk, sk) != -1 ||
        crypto_verify_48(shared, zero_secret))
        fail("nistp384 did not reject a zero scalar and clear the secret\n");
    test_unhex(sk, p384_order, SECRETKEY_BYTES);
    if (crypto_dh_nistp384(shared, peer_pk, sk) != -1)
        fail("nistp384 accepted the group order as a scalar\n");
}

static void test_dh_nistp384_rfc5903(unsigned char *sk, unsigned char *pk,
                                     unsigned char *shared) {
    /* RFC 5903, section 8.2. Public keys are x || y and the secret is girx. */
    static const struct {
        const char *scalar;
        const char *peer_publickey;
    } vectors[] = {
        {
            "099f3c7034d4a2c699884d73a375a67f7624ef7c6b3c0f16"
            "0647b67414dce655e35b538041e649ee3faef896783ab194",
            "e558dbef53eecde3d3fccfc1aea08a89a987475d12fd950d"
            "83cfa41732bc509d0d1ac43a0336def96fda41d0774a3571"
            "dcfbec7aacf3196472169e838430367f66eebe3c6e70c416"
            "dd5f0c68759dd1fff83fa40142209dff5eaad96db9e6386c",
        },
        {
            "41cb0779b4bdb85d47846725fbec3c9430fab46cc8dc5060"
            "855cc9bda0aa2942e0308312916b8ed2960e4bd55a7448fc",
            "667842d7d180ac2cde6f74f37551f55755c7645c20ef73e3"
            "1634fe72b4c55ee6de3ac808acb4bdb4c88732aee95f41aa"
            "9482ed1fc0eeb9cafc4984625ccfc23f65032149e0e144ad"
            "a024181535a0f38eeb9fcff3c2c947dae69b4c634573a81c",
        },
    };
    static const char shared_secret[] =
        "11187331c279962d93d604243fd592cb9d0a926f422e4718"
        "7521287e7156c5c4d603135569b9e9d09cf5d4a270f59746";
    enum {
        SECRETKEY_BYTES = crypto_dh_nistp384_SECRETKEYBYTES,
        PUBLICKEY_BYTES = crypto_dh_nistp384_PUBLICKEYBYTES,
        SHARED_BYTES = crypto_dh_nistp384_BYTES,
    };
    unsigned char expected[SHARED_BYTES];

    test_unhex(expected, shared_secret, sizeof expected);
    for (size_t i = 0; i < sizeof vectors / sizeof vectors[0]; ++i) {
        test_unhex(sk, vectors[i].scalar, SECRETKEY_BYTES);
        test_unhex(pk, vectors[i].peer_publickey, PUBLICKEY_BYTES);
        secret(sk, SECRETKEY_BYTES);
        int err = crypto_dh_nistp384(shared, pk, sk);
        public(&err, sizeof err);
        public(shared, SHARED_BYTES);
        if (err || memcmp(shared, expected, SHARED_BYTES))
            fail("nistp384 RFC 5903 shared secret mismatch for party %zu\n", i);
    }
}

static void test_dh_nistp384_success(int err, const char *function) {
    public(&err, sizeof err);
    if (err) fail("failure: %s returned %d\n", function, err);
}

static void test_dh_nistp384_impl(long long offset) {
    const long long alen = crypto_dh_nistp384_SECRETKEYBYTES;
    const long long blen = crypto_dh_nistp384_SECRETKEYBYTES;
    const long long clen = crypto_dh_nistp384_PUBLICKEYBYTES;
    const long long dlen = crypto_dh_nistp384_PUBLICKEYBYTES;
    const long long elen = crypto_dh_nistp384_BYTES;
    const long long flen = crypto_dh_nistp384_BYTES;

    void *a_storage = callocplus(alen);
    void *b_storage = callocplus(blen);
    void *c_storage = callocplus(clen);
    void *d_storage = callocplus(dlen);
    void *e_storage = callocplus(elen);
    void *f_storage = callocplus(flen);
    void *a2_storage = callocplus(alen);
    void *b2_storage = callocplus(blen);
    void *c2_storage = callocplus(clen);
    void *d2_storage = callocplus(dlen);
    void *e2_storage = callocplus(elen);
    void *f2_storage = callocplus(flen);

    unsigned char *a = (unsigned char *) aligned(a_storage, alen) + offset;
    unsigned char *b = (unsigned char *) aligned(b_storage, blen) + offset;
    unsigned char *c = (unsigned char *) aligned(c_storage, clen) + offset;
    unsigned char *d = (unsigned char *) aligned(d_storage, dlen) + offset;
    unsigned char *e = (unsigned char *) aligned(e_storage, elen) + offset;
    unsigned char *f = (unsigned char *) aligned(f_storage, flen) + offset;
    unsigned char *a2 = (unsigned char *) aligned(a2_storage, alen) + offset;
    unsigned char *b2 = (unsigned char *) aligned(b2_storage, blen) + offset;
    unsigned char *c2 = (unsigned char *) aligned(c2_storage, clen) + offset;
    unsigned char *d2 = (unsigned char *) aligned(d2_storage, dlen) + offset;
    unsigned char *e2 = (unsigned char *) aligned(e2_storage, elen) + offset;
    unsigned char *f2 = (unsigned char *) aligned(f2_storage, flen) + offset;

    test_p384_arithmetic();
    test_p384_group();
    test_dh_nistp384_vectors(a, b, c, d, e);
    test_dh_nistp384_rfc5903(a, c, e);

    /* P-384 validates public keys, so only private scalars are secret. */
    for (long long checksumbig = 0; checksumbig < 2; ++checksumbig) {
        long long loops = checksumbig ? 512 : 64;

        if (checksumbig && valgrind) break;
        checksum_clear();

        for (long long loop = 0; loop < loops; ++loop) {

            output_prepare(c2, c, clen);
            output_prepare(a2, a, alen);
            test_dh_nistp384_success(crypto_dh_nistp384_keypair(c, a),
                                     "crypto_dh_nistp384_keypair");
            public(c, clen);
            public(a, alen);
            checksum(c, clen);
            checksum(a, alen);
            output_compare(c2, c, clen, "crypto_dh_nistp384_keypair");
            output_compare(a2, a, alen, "crypto_dh_nistp384_keypair");
            output_prepare(d2, d, dlen);
            output_prepare(b2, b, blen);
            test_dh_nistp384_success(crypto_dh_nistp384_keypair(d, b),
                                     "crypto_dh_nistp384_keypair");
            public(d, dlen);
            public(b, blen);
            checksum(d, dlen);
            checksum(b, blen);
            output_compare(d2, d, dlen, "crypto_dh_nistp384_keypair");
            output_compare(b2, b, blen, "crypto_dh_nistp384_keypair");
            output_prepare(e2, e, elen);
            memcpy(d2, d, dlen);
            double_canary(d2, d, dlen);
            memcpy(a2, a, alen);
            double_canary(a2, a, alen);
            secret(a, alen);
            test_dh_nistp384_success(crypto_dh_nistp384(e, d, a),
                                     "crypto_dh_nistp384");
            public(a, alen);
            public(e, elen);
            checksum(e, elen);
            output_compare(e2, e, elen, "crypto_dh_nistp384");
            input_compare(d2, d, dlen, "crypto_dh_nistp384");
            input_compare(a2, a, alen, "crypto_dh_nistp384");

            double_canary(e2, e, elen);
            double_canary(d2, d, dlen);
            double_canary(a2, a, alen);
            secret(a2, alen);
            test_dh_nistp384_success(crypto_dh_nistp384(e2, d2, a2),
                                     "crypto_dh_nistp384");
            public(a2, alen);
            public(e2, elen);
            if (memcmp(e2, e, elen) != 0)
                fail("failure: crypto_dh_nistp384 is nondeterministic\n");

            double_canary(d2, d, dlen);
            double_canary(a2, a, alen);
            secret(a, alen);
            test_dh_nistp384_success(crypto_dh_nistp384(d2, d2, a),
                                     "crypto_dh_nistp384");
            public(d2, elen);
            public(a, alen);
            if (memcmp(d2, e, elen) != 0 ||
                memcmp(d2 + elen, d + elen, dlen - elen) != 0)
                fail("failure: crypto_dh_nistp384 does not handle d=e "
                     "overlap\n");
            output_compare(d, d2, dlen, "crypto_dh_nistp384 d=e overlap");
            input_compare(a2, a, alen, "crypto_dh_nistp384 d=e overlap");
            memcpy(d2, d, dlen);
            double_canary(d2, d, dlen);
            secret(a2, alen);
            test_dh_nistp384_success(crypto_dh_nistp384(a2, d, a2),
                                     "crypto_dh_nistp384");
            public(a2, elen);
            if (memcmp(a2, e, elen) != 0)
                fail("failure: crypto_dh_nistp384 does not handle a=e "
                     "overlap\n");
            output_compare(a, a2, alen, "crypto_dh_nistp384 a=e overlap");
            input_compare(d2, d, dlen, "crypto_dh_nistp384 a=e overlap");
            memcpy(a2, a, alen);
            output_prepare(f2, f, flen);
            memcpy(c2, c, clen);
            double_canary(c2, c, clen);
            memcpy(b2, b, blen);
            double_canary(b2, b, blen);
            secret(b, blen);
            test_dh_nistp384_success(crypto_dh_nistp384(f, c, b),
                                     "crypto_dh_nistp384");
            public(b, blen);
            public(f, flen);
            checksum(f, flen);
            output_compare(f2, f, flen, "crypto_dh_nistp384");
            input_compare(c2, c, clen, "crypto_dh_nistp384");
            input_compare(b2, b, blen, "crypto_dh_nistp384");

            double_canary(f2, f, flen);
            double_canary(c2, c, clen);
            double_canary(b2, b, blen);
            secret(b2, blen);
            test_dh_nistp384_success(crypto_dh_nistp384(f2, c2, b2),
                                     "crypto_dh_nistp384");
            public(b2, blen);
            public(f2, flen);
            if (memcmp(f2, f, flen) != 0)
                fail("failure: crypto_dh_nistp384 is nondeterministic\n");

            double_canary(c2, c, clen);
            double_canary(b2, b, blen);
            secret(b, blen);
            test_dh_nistp384_success(crypto_dh_nistp384(c2, c2, b),
                                     "crypto_dh_nistp384");
            public(c2, flen);
            public(b, blen);
            if (memcmp(c2, f, flen) != 0 ||
                memcmp(c2 + flen, c + flen, clen - flen) != 0)
                fail("failure: crypto_dh_nistp384 does not handle c=f "
                     "overlap\n");
            output_compare(c, c2, clen, "crypto_dh_nistp384 c=f overlap");
            input_compare(b2, b, blen, "crypto_dh_nistp384 c=f overlap");
            memcpy(c2, c, clen);
            double_canary(c2, c, clen);
            secret(b2, blen);
            test_dh_nistp384_success(crypto_dh_nistp384(b2, c, b2),
                                     "crypto_dh_nistp384");
            public(b2, flen);
            if (memcmp(b2, f, flen) != 0)
                fail("failure: crypto_dh_nistp384 does not handle b=f "
                     "overlap\n");
            output_compare(b, b2, blen, "crypto_dh_nistp384 b=f overlap");
            input_compare(c2, c, clen, "crypto_dh_nistp384 b=f overlap");
            memcpy(b2, b, blen);

            if (memcmp(f, e, elen) != 0)
                fail("failure: crypto_dh_nistp384 not associative\n");
        }
        checksum_expected(dh_nistp384_checksums[checksumbig]);
    }

    knownrandombytes_clear();
    free(f2_storage);
    free(e2_storage);
    free(d2_storage);
    free(c2_storage);
    free(b2_storage);
    free(a2_storage);
    free(f_storage);
    free(e_storage);
    free(d_storage);
    free(c_storage);
    free(b_storage);
    free(a_storage);
}

static void test_dh_nistp384(void) {
    if (targeto && strcmp(targeto, "dh")) return;
    if (targetp && strcmp(targetp, "nistp384")) return;

    for (long long offset = 0; offset < 2; ++offset) {
        if (targetoffset && atol(targetoffset) != offset) continue;
        if (offset && valgrind) break;
        printf("dh_nistp384 offset %lld\n", offset);
        forked(test_dh_nistp384_impl, offset);
    }
}
