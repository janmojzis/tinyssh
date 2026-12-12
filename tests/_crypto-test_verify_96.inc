/* Derived from supercop/crypto_verify/try.c via _crypto-test_verify_32.inc. */

#include "crypto_verify_96.h"

static void test_verify_96_check(unsigned char *x, unsigned char *y,
                                 int expected) {
    const long long len = crypto_verify_96_BYTES;
    secret(x, len);
    secret(y, len);
    int result = crypto_verify_96(x, y);
    public(x, len);
    public(y, len);
    public(&result, sizeof result);

    if (result != expected)
        fail("failure: verify_96 returned %d, expected %d\n", result, expected);
}

static void test_verify_96_impl(long long offset) {
    const long long len = crypto_verify_96_BYTES;
    void *x_storage = callocplus(len);
    void *y_storage = callocplus(len);
    unsigned char *x = (unsigned char *) aligned(x_storage, len) + offset;
    unsigned char *y = (unsigned char *) aligned(y_storage, len) + offset;

    randombytes(x, len);
    randombytes(y, len);
    public(x, len);
    public(y, len);
    test_verify_96_check(x, y, memcmp(x, y, len) ? -1 : 0);

    memcpy(y, x, len);
    test_verify_96_check(x, y, 0);
    for (long long i = 0; i < len; ++i) {
        for (unsigned int bit = 1; bit < 256; bit <<= 1) {
            y[i] ^= bit;
            test_verify_96_check(x, y, -1);
            y[i] ^= bit;
        }
    }

    free(y_storage);
    free(x_storage);
}

static void test_verify_96(void) {
    if (targeto && strcmp(targeto, "verify")) return;
    if (targetp && strcmp(targetp, "96")) return;
    if (targeti && strcmp(targeti, ".") &&
        strcmp(targeti, crypto_verify_96_IMPLEMENTATION))
        return;
    if (targetn && atol(targetn) != -1) return;

    for (long long offset = 0; offset < (valgrind ? 1 : 2); ++offset) {
        if (targetoffset && atol(targetoffset) != offset) continue;
        printf("verify_96 offset %lld\n", offset);
        forked(test_verify_96_impl, offset);
    }
}
