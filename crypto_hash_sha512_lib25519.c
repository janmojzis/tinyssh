#include "haslib25519.h"
#ifdef HASLIB25519

#include <lib25519.h>
#include "crypto_hash_sha512.h"

void crypto_hash_sha512_lib25519(unsigned char *o, const unsigned char *m,
                                long long n) {
    if (!m) return;
    lib25519_hash_sha512(o, m, n);
}

#endif
