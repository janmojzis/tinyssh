#include <limits.h>

#include "haslib1305.h"
#if defined(HASLIB1305)
#include <lib1305.h>
#else
#include "poly1305.h"
#endif
#include "crypto_onetimeauth_poly1305.h"

int crypto_onetimeauth_poly1305(unsigned char *out, const unsigned char *m,
                                unsigned long long n,
                                const unsigned char *key) {
    if (n > LLONG_MAX) return -1;
    poly1305(out, m, (long long) n, key);
    return 0;
}

int crypto_onetimeauth_poly1305_verify(const unsigned char *tag,
                                       const unsigned char *m,
                                       unsigned long long n,
                                       const unsigned char *key) {
    if (n > LLONG_MAX) return -1;
    return poly1305_verify(tag, m, (long long) n, key);
}
