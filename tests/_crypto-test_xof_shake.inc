/* XOF checks adapted from libmceliece/command/mceliece-test.c. */
#include "crypto_xof_shake128.h"
#include "crypto_xof_shake256.h"

enum { SHAKE_TEST_MAX = 16384 };

struct shake_test {
    const char *name;
    void (*xof)(unsigned char *, long long, const unsigned char *, long long);
    long long rate;
    const char *boundary_checksum;
    const char *random_checksums[2];
};

struct shake_test_buffers {
    unsigned char *in, *out, *in_copy, *out_copy;
};

static void test_xof_shake_case(const struct shake_test *test,
                                const struct shake_test_buffers *buffers,
                                long long inlen, long long outlen) {
    unsigned char *in = buffers->in, *out = buffers->out;
    unsigned char *in_copy = buffers->in_copy, *out_copy = buffers->out_copy;
    long long span = inlen > outlen ? inlen : outlen;

    memset(out, 0x55, outlen);
    output_prepare(out_copy, out, outlen);
    input_prepare(in_copy, in, inlen);
    secret(in, inlen);
    test->xof(out, outlen, in, inlen);
    public(in, inlen);
    public(out, outlen);
    output_compare(out_copy, out, outlen, test->name);
    input_compare(in_copy, in, inlen, test->name);
    checksum(out, outlen);

    memset(out_copy, 0xaa, outlen);
    double_canary(out_copy, out, outlen);
    double_canary(in_copy, in, inlen);
    secret(in_copy, inlen);
    test->xof(out_copy, outlen, in_copy, inlen);
    public(in_copy, inlen);
    public(out_copy, outlen);
    output_compare(out, out_copy, outlen, test->name);
    input_compare(in, in_copy, inlen, test->name);
    if (memcmp(out, out_copy, outlen) != 0)
        fail("failure: %s is nondeterministic (%lld input, %lld output)\n",
             test->name, inlen, outlen);

    double_canary(in_copy, in, span);
    secret(in_copy, inlen);
    test->xof(in_copy, outlen, in_copy, inlen);
    public(in_copy, span);
    output_compare(in, in_copy, span, test->name);
    if (memcmp(out, in_copy, outlen) != 0 ||
        (inlen > outlen &&
         memcmp(in + outlen, in_copy + outlen, inlen - outlen) != 0))
        fail("failure: %s mishandles in-place output (%lld input, %lld "
             "output)\n",
             test->name, inlen, outlen);
}

static void test_xof_shake_lengths(const struct shake_test *test,
                                   const struct shake_test_buffers *buffers) {
    long long rate = test->rate;
    const long long lengths[] = {
        0,        1,           7, 8, 9, rate - 1, rate, rate + 1, 2 * rate - 1,
        2 * rate, 2 * rate + 1};
    const long long num_lengths = sizeof lengths / sizeof lengths[0];
    unsigned char untouched = 0xa5;

    test->xof(&untouched, 1, &untouched, -1);
    test->xof(&untouched, -1, &untouched, 1);
    if (untouched != 0xa5)
        fail("failure: %s accepts a negative length\n", test->name);

    checksum_clear();
    for (long long i = 0; i < num_lengths; ++i)
        for (long long j = 0; j < num_lengths; ++j)
            test_xof_shake_case(test, buffers, lengths[i], lengths[j]);
    checksum_expected(test->boundary_checksum);

    for (long long group = 0; group < (valgrind ? 1u : 2u); ++group) {
        long long loops = group ? 512 : 64;
        long long maxlen = group ? SHAKE_TEST_MAX : 128;

        checksum_clear();
        for (long long i = 0; i < loops; ++i) {
            long long inlen = myrandom() % (maxlen + 1);
            long long outlen = myrandom() % (maxlen + 1);
            test_xof_shake_case(test, buffers, inlen, outlen);
        }
        checksum_expected(test->random_checksums[group]);
    }
}

static void test_xof_shake(void) {
    /* OpenSSL reference outputs. The two SHAKE256 random checksums also
     * match libmceliece. */
    static const struct shake_test cases[] = {
        {"shake128",
         crypto_xof_shake128,
         168,
         "cb6f0e763fd53072d176a7a9b4ea59261fad0c9795abf4e554ce3501c0f4ffaf",
         {"290d40bcf875d7b10276a697f9a73751084a57bbdf776d57e4911b2ac892abc7",
          "0857ae60a1ed4b4909b8302f56dd0f795e8f011fa833bce1ef7b4b01ff773bc8"}},
        {"shake256",
         crypto_xof_shake256,
         136,
         "e62fb8f161cbfd693320b2a27e0a57ddd92a1f8905ddbe94a4e526902bb501d2",
         {"a3c4908bf4412d650a1f0a69587778b72aeea66db5a9991a4f0cf2d782ca65b9",
          "cfec0f87445678928e802011140a1df31a1692ec574364da56ddaaf3d4a7d69e"}},
    };
    const long long num_cases = sizeof cases / sizeof cases[0];
    void *storage[4];
    unsigned char *data[4];

    if (targeto && strcmp(targeto, "hash")) return;
    if (targetp && strcmp(targetp, "shake128") && strcmp(targetp, "shake256"))
        return;

    for (long long i = 0; i < 4; ++i) {
        storage[i] = callocplus(SHAKE_TEST_MAX);
        data[i] = aligned(storage[i], SHAKE_TEST_MAX);
    }
    for (long long i = 0; i < num_cases; ++i) {
        if (targetp && strcmp(targetp, cases[i].name)) continue;
        for (long long offset = 0; offset < (valgrind ? 1 : 2); ++offset) {
            if (targetoffset && atol(targetoffset) != offset) continue;
            const struct shake_test_buffers buffers = {
                data[0] + offset,
                data[1] + offset,
                data[2] + offset,
                data[3] + offset,
            };
            printf("xof_%s offset %lld\n", cases[i].name, offset);
            test_xof_shake_lengths(&cases[i], &buffers);
        }
    }
    for (long long i = 0; i < 4; ++i) free(storage[i]);
}
