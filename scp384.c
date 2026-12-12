#include "cleanup.h"
#include "scp384.h"

static const scp384 order = {0xccc52973, 0xecec196a, 0x48b0a77a, 0x581a0db2,
                             0xf4372ddf, 0xc7634d81, 0xffffffff, 0xffffffff,
                             0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff};

/* R = 2^384, with residues reduced modulo the group order. */
static const scp384 r = {0x333ad68d, 0x1313e695, 0xb74f5885,
                         0xa7e5f24d, 0x0bc8d220, 0x389cb27e};
static const scp384 rr = {0x19b409a9, 0x2d319b24, 0xdf1aa419, 0xff3d81e5,
                          0xfcb82947, 0xbc3e483a, 0x4aab1cc5, 0xd40d4917,
                          0x28266895, 0x3fb05b7a, 0x2b39bf21, 0x0c84ee01};
static const scp384 one = {1};

int scp384_frombytes(scp384 out, const unsigned char in[48]) {
    scp384 raw;
    crypto_uint32 changed = 0, nonzero = 0;

    for (int i = 0; i < 12; ++i)
        raw[i] = crypto_uint32_load_bigendian(in + 44 - 4 * i);
    fep384_copy(out, raw);
    fep384_reducesmall(out, order, 0);
    for (int i = 0; i < 12; ++i) {
        changed |= raw[i] ^ out[i];
        nonzero |= raw[i];
    }
    cleanup(raw);
    return -(int) (crypto_uint32_nonzero_01(changed) |
                   crypto_uint32_zero_01(nonzero));
}

void scp384_tobytes(unsigned char out[48], const scp384 in) {
    for (int i = 0; i < 12; ++i)
        crypto_uint32_store_bigendian(out + 44 - 4 * i, in[i]);
}

void scp384_add(scp384 out, const scp384 a, const scp384 b) {
    crypto_uint64 carry = 0;
    for (int i = 0; i < 12; ++i) {
        carry += (crypto_uint64) a[i] + b[i];
        out[i] = (crypto_uint32) carry;
        carry >>= 32;
    }
    fep384_reducesmall(out, order, carry);
}

/* Compute a*b/R modulo n. Cancel one low word per reduction step.
   Each word multiply-add fits in 64 bits. For a,b < n the result
   before the final conditional subtraction is below 2n. */
static void montgomery(scp384 out, const scp384 a, const scp384 b) {
    const crypto_uint32 n0_inverse = 0xe88fdc45; /* -1/n mod 2^32 */
    crypto_uint32 t[25] = {0};

    for (int i = 0; i < 12; ++i) {
        crypto_uint64 carry = 0;
        for (int j = 0; j < 12; ++j) {
            carry += (crypto_uint64) a[i] * b[j] + t[i + j];
            t[i + j] = (crypto_uint32) carry;
            carry >>= 32;
        }
        t[i + 12] = (crypto_uint32) carry;
    }

    for (int i = 0; i < 12; ++i) {
        crypto_uint32 factor = t[i] * n0_inverse;
        crypto_uint64 carry = 0;
        for (int j = 0; j < 12; ++j) {
            carry += (crypto_uint64) factor * order[j] + t[i + j];
            t[i + j] = (crypto_uint32) carry;
            carry >>= 32;
        }
        for (int j = i + 12; j < 25; ++j) {
            carry += t[j];
            t[j] = (crypto_uint32) carry;
            carry >>= 32;
        }
    }

    for (int i = 0; i < 12; ++i) out[i] = t[i + 12];
    fep384_reducesmall(out, order, t[24]);
    cleanup(t);
}

void scp384_mul(scp384 out, const scp384 a, const scp384 b) {
    scp384 am;
    montgomery(am, a, rr);
    montgomery(out, am, b);
    cleanup(am);
}

void scp384_inv(scp384 out, const scp384 a) {
    scp384 acc, powers[16];
    fep384_copy(powers[0], r);
    montgomery(powers[1], a, rr);
    for (int i = 2; i < 16; ++i)
        montgomery(powers[i], powers[i - 1], powers[1]);

    /* Window indices come from the public, fixed exponent n-2. */
    fep384_copy(acc, r);
    for (int i = 95; i >= 0; --i) {
        crypto_uint32 word = order[i / 8] - 2 * (i < 8);
        crypto_uint32 digit = (word >> (4 * (i % 8))) & 15;
        for (int j = 0; j < 4; ++j) montgomery(acc, acc, acc);
        montgomery(acc, acc, powers[digit]);
    }
    montgomery(out, acc, one);
    cleanup(acc);
    cleanup(powers);
}
