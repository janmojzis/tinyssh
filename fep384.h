#ifndef FEP384_H____
#define FEP384_H____

#include "crypto_uint32.h"
#include "crypto_uint64.h"

typedef crypto_uint32 fep384[12];

extern void fep384_0(fep384);
extern void fep384_1(fep384);
extern void fep384_copy(fep384, const fep384);
extern void fep384_cmov(fep384, const fep384, crypto_uint32);
extern void fep384_reducesmall(fep384, const fep384, const crypto_uint64);

extern void fep384_mul(fep384, const fep384, const fep384);
extern void fep384_sq(fep384, const fep384);
extern void fep384_mul2(fep384, const fep384);
extern void fep384_mul3(fep384, const fep384);
extern void fep384_mul6(fep384, const fep384);
extern void fep384_inv(fep384, const fep384);
extern void fep384_add(fep384, const fep384, const fep384);
extern void fep384_sub(fep384, const fep384, const fep384);

extern void fep384_tobytes(unsigned char *, const fep384);
extern void fep384_frombytes(fep384, const unsigned char *);

extern int fep384_isnonzero(const fep384);

#endif
