#ifndef crypto_onetimeauth_poly1305_H
#define crypto_onetimeauth_poly1305_H

#include "haslib1305.h"
#ifndef HASLIB1305
#include "poly1305.h"
#define crypto_onetimeauth_poly1305_IMPLEMENTATION "tinyssh"
#define crypto_onetimeauth_poly1305_VERSION poly1305_VERSION
#else
#include <lib1305.h>
#define crypto_onetimeauth_poly1305_IMPLEMENTATION "lib1305"
#define crypto_onetimeauth_poly1305_VERSION lib1305_version
#endif


#define crypto_onetimeauth_poly1305_BYTES poly1305_BYTES
#define crypto_onetimeauth_poly1305_KEYBYTES poly1305_KEYBYTES
extern int crypto_onetimeauth_poly1305(unsigned char *,
                                       const unsigned char *,
                                       unsigned long long,
                                       const unsigned char *);
extern int crypto_onetimeauth_poly1305_verify(const unsigned char *,
                                              const unsigned char *,
                                              unsigned long long,
                                              const unsigned char *);


#endif
