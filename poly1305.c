#include "poly1305.h"
#include "crypto_verify_16.h"

#if defined(poly1305_SCALAR64) || defined(poly1305_SCALAR32)

void poly1305(unsigned char *out, const unsigned char *m,
              long long n, const unsigned char *key) {
#ifdef poly1305_SCALAR64
    poly1305_scalar64(out, m, n, key);
#endif
#ifdef poly1305_SCALAR32
    poly1305_scalar32(out, m, n, key);
#endif
}

int poly1305_verify(const unsigned char *tag, const unsigned char *m,
                    long long n, const unsigned char *key) {
    unsigned char correct[poly1305_BYTES];

    poly1305(correct, m, n, key);
    return crypto_verify_16(tag, correct);
}

#endif
