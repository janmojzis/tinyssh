#include "haslib25519.h"
#ifdef HASLIB25519

#include <limits.h>

#include <lib25519.h>
#include "crypto_sign_ed25519.h"

int crypto_sign_ed25519_lib25519(unsigned char *sm, long long *smlen,
                                 const unsigned char *m, long long n,
                                 const unsigned char *skorig) {
    *smlen = 0;
    if (n < 0 || n > LLONG_MAX - crypto_sign_ed25519_BYTES) return -1;
    lib25519_sign_ed25519(sm, smlen, m, n, skorig);
    return 0;
}

int crypto_sign_ed25519_lib25519_open(unsigned char *m,
                                      long long *mlen,
                                      const unsigned char *sm,
                                      long long n,
                                      const unsigned char *pk) {
    *mlen = 0;
    if (n < 0) return -1;
    if (lib25519_sign_ed25519_open(m, mlen, sm, n, pk) != 0) {
        *mlen = 0;
        return -1;
    }
    return 0;
}

int crypto_sign_ed25519_lib25519_keypair(unsigned char *pk, unsigned char *sk) {
    lib25519_sign_ed25519_keypair(pk, sk);
    return 0;
}

#endif
