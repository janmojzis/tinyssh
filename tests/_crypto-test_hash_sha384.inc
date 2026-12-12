#include "crypto_hash_sha384.h"

static void test_hash_sha384_vector(unsigned char *digest,
                                    const unsigned char *message, size_t len,
                                    const char *hex) {
    unsigned char expected[crypto_hash_sha384_BYTES];

    test_unhex(expected, hex, sizeof expected);
    crypto_hash_sha384(digest, message, len);
    if (memcmp(digest, expected, sizeof expected))
        fail("sha384 digest mismatch at length %zu\n", len);
}

static void test_hash_sha384_vectors(unsigned char *digest,
                                     unsigned char *message) {
    /* OpenSSL SHA-384 digests for repeated 'a' bytes. */
    static const struct {
        size_t len;
        const char *digest;
    } vectors[] = {
        {0, "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434"
            "c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"},
        {111, "3c37955051cb5c3026f94d551d5b5e2ac38d572ae4e071720"
              "85fed81f8466b8f90dc23a8ffcdea0b8d8e58e8fdacc80a"},
        {112, "187d4e07cb306103c69967bf544d0dfbe9042577599c73c330"
              "abc0cb64c61236d5ed565ee19119d8c31779a38f791fcd"},
        {127, "9bd06b1763c2cf7aef40e795dc65bc96d59c41b537f3ad72"
              "ebdefd485476b5717c1aeb37c327fe9c1831b12b9efd08ae"},
        {128, "edb12730a366098b3b2beac75a3bef1b0969b15c48e2163c2"
              "3d96994f8d1bef760c7e27f3c464d3829f56c0d53808b0b"},
        {129, "39b6f5a7b0e781dbc419f72e49b30eaac10f2c98c4403bc6"
              "10da31067fd1b48f324138c8615d2b496d08d73d5e865326"},
    };

    memset(message, 'a', 129);
    for (size_t i = 0; i < sizeof vectors / sizeof vectors[0]; ++i)
        test_hash_sha384_vector(digest, message, vectors[i].len,
                                vectors[i].digest);

    memcpy(message, "abc", 3);
    test_hash_sha384_vector(digest, message, 3,
                            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded163"
                            "1a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7");

    for (size_t i = 0; i < 256; ++i) message[i] = (unsigned char) i;
    test_hash_sha384_vector(digest, message, 256,
                            "ffdaebff65ed05cf400f0221c4ccfb4b2104fb6a51f87e40"
                            "be6c4309386bfdec2892e9179b34632331a59592737db5c5");
}

/* Generic checks adapted from _crypto-test_hash_sha512.inc. */
static void test_hash_sha384_impl(long long offset) {
    enum { DIGEST_BYTES = crypto_hash_sha384_BYTES, MAX_MESSAGE_BYTES = 4096 };
    /* Generated with the same test inputs and OpenSSL's SHA-384. */
    static const char *const checksums[] = {
        "1c1c91291fdd898193d2be03bfdcf55d0a6c4ee8f708d1888bbe348ea468cfe3",
        "2dd5824ff1f3426462c91410e5f2e42547a8a8811247eaa12e651a7c8386ad6b",
    };
    void *digest_storage = callocplus(DIGEST_BYTES);
    void *digest_copy_storage = callocplus(DIGEST_BYTES);
    void *message_storage = callocplus(MAX_MESSAGE_BYTES);
    void *message_copy_storage = callocplus(MAX_MESSAGE_BYTES);
    unsigned char *digest =
        (unsigned char *) aligned(digest_storage, DIGEST_BYTES) + offset;
    unsigned char *digest_copy =
        (unsigned char *) aligned(digest_copy_storage, DIGEST_BYTES) + offset;
    unsigned char *message =
        (unsigned char *) aligned(message_storage, MAX_MESSAGE_BYTES) + offset;
    unsigned char *message_copy =
        (unsigned char *) aligned(message_copy_storage, MAX_MESSAGE_BYTES) +
        offset;

    test_hash_sha384_vectors(digest, message);
    for (int large = 0; large < (valgrind ? 1 : 2); ++large) {
        long long loops = large ? 512 : 64;
        long long maxlen = large ? MAX_MESSAGE_BYTES : 128;
        checksum_clear();

        for (long long i = 0; i < loops; ++i) {
            long long len = myrandom() % (maxlen + 1);
            output_prepare(digest_copy, digest, DIGEST_BYTES);
            input_prepare(message_copy, message, len);
            secret(message, len);
            crypto_hash_sha384(digest, message, len);
            public(message, len);
            public(digest, DIGEST_BYTES);
            checksum(digest, DIGEST_BYTES);
            output_compare(digest_copy, digest, DIGEST_BYTES, "sha384");
            input_compare(message_copy, message, len, "sha384");

            secret(message_copy, len);
            crypto_hash_sha384(digest_copy, message_copy, len);
            public(message_copy, len);
            public(digest_copy, DIGEST_BYTES);
            if (memcmp(digest_copy, digest, DIGEST_BYTES) != 0)
                fail("sha384 repeated digest mismatch at length %lld\n", len);

            long long overlap_len = len > DIGEST_BYTES ? len : DIGEST_BYTES;
            double_canary(message_copy, message, overlap_len);
            secret(message_copy, len);
            crypto_hash_sha384(message_copy, message_copy, len);
            public(message_copy, overlap_len);
            if (memcmp(message_copy, digest, DIGEST_BYTES) != 0)
                fail("sha384 in-place digest mismatch at length %lld\n", len);
            if (len > DIGEST_BYTES &&
                memcmp(message_copy + DIGEST_BYTES, message + DIGEST_BYTES,
                       len - DIGEST_BYTES) != 0)
                fail("sha384 in-place hash overwrites the message tail at "
                     "length %lld\n",
                     len);
            output_compare(message, message_copy, overlap_len,
                           "sha384 in-place hash");
        }
        checksum_expected(checksums[large]);
    }

    free(message_copy_storage);
    free(message_storage);
    free(digest_copy_storage);
    free(digest_storage);
}

static void test_hash_sha384(void) {
    if (targeto && strcmp(targeto, "hash")) return;
    if (targetp && strcmp(targetp, "sha384")) return;
    if (targeti && strcmp(targeti, ".") &&
        strcmp(targeti, crypto_hash_sha384_IMPLEMENTATION))
        return;
    if (targetn && atol(targetn) != -1) return;

    for (long long offset = 0; offset < (valgrind ? 1 : 2); ++offset) {
        if (targetoffset && atol(targetoffset) != offset) continue;
        printf("hash_sha384 offset %lld\n", offset);
        forked(test_hash_sha384_impl, offset);
    }
}
