#ifndef NISTP384_SCP384_H
#define NISTP384_SCP384_H

#include "fep384.h"

typedef fep384 scp384;

/* Decode and reduce. Return 0 exactly for inputs in [1, n-1]. */
extern int scp384_frombytes(scp384 out, const unsigned char in[48]);
extern void scp384_tobytes(unsigned char out[48], const scp384 in);
extern void scp384_add(scp384 out, const scp384 a, const scp384 b);
extern void scp384_mul(scp384 out, const scp384 a, const scp384 b);
extern void scp384_inv(scp384 out, const scp384 a);

#endif
