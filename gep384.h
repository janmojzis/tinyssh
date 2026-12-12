#ifndef GEP384_H____
#define GEP384_H____

#include "fep384.h"

typedef fep384 gep384[3]; /* X, Y, Z */

extern void gep384_add(gep384, gep384, gep384);

/* Scalars are reduced modulo the group order and stored least significant
   word first. Zero is allowed. */
extern void gep384_scalarmult(gep384, gep384, const crypto_uint32 scalar[12]);
extern void gep384_scalarmult_base(gep384, const crypto_uint32 scalar[12]);

/* Encode affine coordinates without modifying the input point.
   The output is valid only when the return value is zero. */
extern int gep384_tobytes(unsigned char *, gep384);

/* Decode x || y and check the curve equation. Callers accepting public
   keys must also check that the input coordinates are canonical. */
extern int gep384_frombytes(gep384, const unsigned char *);

#endif
