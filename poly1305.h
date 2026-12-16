#ifndef poly1305_H
#define poly1305_H

#include "haslib1305.h"
#ifndef HASLIB1305
#if defined(__SIZEOF_INT128__)
#define poly1305_SCALAR64
#else
#define poly1305_SCALAR32
#endif
#endif

#ifdef poly1305_SCALAR64
extern void poly1305_scalar64(unsigned char *, const unsigned char *,
                              long long, const unsigned char *);
#endif

#ifdef poly1305_SCALAR32
extern void poly1305_scalar32(unsigned char *, const unsigned char *,
                              long long, const unsigned char *);
#endif


#define poly1305_BYTES 16
#define poly1305_KEYBYTES 32
#define poly1305_VERSION "20261111"
extern void poly1305(unsigned char *, const unsigned char *, long long,
                     const unsigned char *);
extern int poly1305_verify(const unsigned char *, const unsigned char *,
                           long long, const unsigned char *);

#endif
