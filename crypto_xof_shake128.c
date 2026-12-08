/*
20261208
*/

#include "cleanup.h"
#include "crypto_uint64.h"
#include "crypto_xof_shake128.h"

#define ROTATE64(x, c) (((x) << (c)) | ((x) >> (64 - (c))))

static const crypto_uint64 rc[24] = {
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a,
    0x8000000080008000, 0x000000000000808b, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008a,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800a, 0x800000008000000a, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008};

static void keccak(crypto_uint64 s[25]) {

    long long i;
    crypto_uint64 t, b[5];

    for (i = 0; i < 24; ++i) {

        /*
        Theta, unrolled:
        for (i = 0; i < 5; ++i) {
            b[i] = s[i] ^ s[i + 5] ^ s[i + 10] ^ s[i + 15] ^ s[i + 20];
        }
        for (i = 0; i < 5; ++i) {
            t = b[(i + 4) % 5] ^ ROTATE64(b[(i + 1) % 5], 1);
            for (j = 0; j < 25; j += 5) s[j + i] ^= t;
        }
        */

        b[0] = s[0] ^ s[5] ^ s[10] ^ s[15] ^ s[20];
        b[1] = s[1] ^ s[6] ^ s[11] ^ s[16] ^ s[21];
        b[2] = s[2] ^ s[7] ^ s[12] ^ s[17] ^ s[22];
        b[3] = s[3] ^ s[8] ^ s[13] ^ s[18] ^ s[23];
        b[4] = s[4] ^ s[9] ^ s[14] ^ s[19] ^ s[24];
        t = b[4] ^ ROTATE64(b[1], 1);
        s[0] ^= t;
        s[5] ^= t;
        s[10] ^= t;
        s[15] ^= t;
        s[20] ^= t;
        t = b[0] ^ ROTATE64(b[2], 1);
        s[1] ^= t;
        s[6] ^= t;
        s[11] ^= t;
        s[16] ^= t;
        s[21] ^= t;
        t = b[1] ^ ROTATE64(b[3], 1);
        s[2] ^= t;
        s[7] ^= t;
        s[12] ^= t;
        s[17] ^= t;
        s[22] ^= t;
        t = b[2] ^ ROTATE64(b[4], 1);
        s[3] ^= t;
        s[8] ^= t;
        s[13] ^= t;
        s[18] ^= t;
        s[23] ^= t;
        t = b[3] ^ ROTATE64(b[0], 1);
        s[4] ^= t;
        s[9] ^= t;
        s[14] ^= t;
        s[19] ^= t;
        s[24] ^= t;

        /* Rho and Pi: */
        t = s[1];
        b[0] = s[10];
        s[10] = ROTATE64(t, 1);
        t = b[0];
        b[0] = s[7];
        s[7] = ROTATE64(t, 3);
        t = b[0];
        b[0] = s[11];
        s[11] = ROTATE64(t, 6);
        t = b[0];
        b[0] = s[17];
        s[17] = ROTATE64(t, 10);
        t = b[0];
        b[0] = s[18];
        s[18] = ROTATE64(t, 15);
        t = b[0];
        b[0] = s[3];
        s[3] = ROTATE64(t, 21);
        t = b[0];
        b[0] = s[5];
        s[5] = ROTATE64(t, 28);
        t = b[0];
        b[0] = s[16];
        s[16] = ROTATE64(t, 36);
        t = b[0];
        b[0] = s[8];
        s[8] = ROTATE64(t, 45);
        t = b[0];
        b[0] = s[21];
        s[21] = ROTATE64(t, 55);
        t = b[0];
        b[0] = s[24];
        s[24] = ROTATE64(t, 2);
        t = b[0];
        b[0] = s[4];
        s[4] = ROTATE64(t, 14);
        t = b[0];
        b[0] = s[15];
        s[15] = ROTATE64(t, 27);
        t = b[0];
        b[0] = s[23];
        s[23] = ROTATE64(t, 41);
        t = b[0];
        b[0] = s[19];
        s[19] = ROTATE64(t, 56);
        t = b[0];
        b[0] = s[13];
        s[13] = ROTATE64(t, 8);
        t = b[0];
        b[0] = s[12];
        s[12] = ROTATE64(t, 25);
        t = b[0];
        b[0] = s[2];
        s[2] = ROTATE64(t, 43);
        t = b[0];
        b[0] = s[20];
        s[20] = ROTATE64(t, 62);
        t = b[0];
        b[0] = s[14];
        s[14] = ROTATE64(t, 18);
        t = b[0];
        b[0] = s[22];
        s[22] = ROTATE64(t, 39);
        t = b[0];
        b[0] = s[9];
        s[9] = ROTATE64(t, 61);
        t = b[0];
        b[0] = s[6];
        s[6] = ROTATE64(t, 20);
        t = b[0];
        b[0] = s[1];
        s[1] = ROTATE64(t, 44);
        t = b[0];

        /*
        Chi, unrolled:
        for (j = 0; j < 25; j += 5) {
             for (i = 0; i < 5; ++i) b[i] = s[j + i];
             for (i = 0; i < 5; ++i) s[j + i] ^= (~b[(i + 1) % 5]) & b[(i + 2) %
        5];
         }
         */
        b[0] = s[0];
        b[1] = s[1];
        b[2] = s[2];
        b[3] = s[3];
        b[4] = s[4];
        s[0] ^= (~b[1]) & b[2];
        s[1] ^= (~b[2]) & b[3];
        s[2] ^= (~b[3]) & b[4];
        s[3] ^= (~b[4]) & b[0];
        s[4] ^= (~b[0]) & b[1];
        b[0] = s[5];
        b[1] = s[6];
        b[2] = s[7];
        b[3] = s[8];
        b[4] = s[9];
        s[5] ^= (~b[1]) & b[2];
        s[6] ^= (~b[2]) & b[3];
        s[7] ^= (~b[3]) & b[4];
        s[8] ^= (~b[4]) & b[0];
        s[9] ^= (~b[0]) & b[1];
        b[0] = s[10];
        b[1] = s[11];
        b[2] = s[12];
        b[3] = s[13];
        b[4] = s[14];
        s[10] ^= (~b[1]) & b[2];
        s[11] ^= (~b[2]) & b[3];
        s[12] ^= (~b[3]) & b[4];
        s[13] ^= (~b[4]) & b[0];
        s[14] ^= (~b[0]) & b[1];
        b[0] = s[15];
        b[1] = s[16];
        b[2] = s[17];
        b[3] = s[18];
        b[4] = s[19];
        s[15] ^= (~b[1]) & b[2];
        s[16] ^= (~b[2]) & b[3];
        s[17] ^= (~b[3]) & b[4];
        s[18] ^= (~b[4]) & b[0];
        s[19] ^= (~b[0]) & b[1];
        b[0] = s[20];
        b[1] = s[21];
        b[2] = s[22];
        b[3] = s[23];
        b[4] = s[24];
        s[20] ^= (~b[1]) & b[2];
        s[21] ^= (~b[2]) & b[3];
        s[22] ^= (~b[3]) & b[4];
        s[23] ^= (~b[4]) & b[0];
        s[24] ^= (~b[0]) & b[1];

        /* Iota */
        s[0] ^= rc[i];
    }
    cleanup(b);
}

/* SHAKE128 168, SHAKE256/SHA3256 136, SHA3512 72 */
#define RATE 168

void crypto_xof_shake128(unsigned char *o, long long olen,
                         const unsigned char *m, long long l) {

    long long i, r = RATE;
    crypto_uint64 s[25] = {0};
    unsigned char x[RATE];
    if (l < 0 || olen < 0) return;

    /* absorb all the input blocks */
    while (l >= r) {
        for (i = 0; i < r / 8; ++i) s[i] ^= crypto_uint64_load(m + 8 * i);
        keccak(s);
        l -= r;
        m += r;
    }

    /* last block and padding */
    for (i = 0; i < l; ++i) x[i] = m[i];
    x[l++] = 0x1f; /* sha3 0x06, shake 0x1f */
    for (i = l; i < r; ++i) x[i] = 0;
    x[r - 1] |= 0x80;
    for (i = 0; i < r / 8; ++i) s[i] ^= crypto_uint64_load(x + 8 * i);

    /* output */
    while (olen >= r) {
        keccak(s);
        for (i = 0; i < r / 8; ++i) crypto_uint64_store(o + 8 * i, s[i]);
        o += r;
        olen -= r;
    }
    if (olen > 0) {
        keccak(s);
        for (i = 0; i < r / 8; ++i) crypto_uint64_store(x + 8 * i, s[i]);
        for (i = 0; i < olen; ++i) o[i] = x[i];
    }
    cleanup(x);
    cleanup(s);
}
