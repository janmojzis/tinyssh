#include "cleanup.h"
#include "fep384.h"
#include "crypto_int64.h"

/*
o = 0
*/
void fep384_0(fep384 o) {

    long long i;
    for (i = 0; i < 12; ++i) o[i] = 0;
}

/*
o = 1
*/
void fep384_1(fep384 o) {

    fep384_0(o);
    o[0] = 1;
}

/*
o = x
*/
void fep384_copy(fep384 o, const fep384 x) {

    long long i;
    for (i = 0; i < 12; ++i) o[i] = x[i];
}

/*
if (b) f = g, with b in {0, 1}
*/
void fep384_cmov(fep384 f, const fep384 g, crypto_uint32 b) {

    long long i;
    crypto_uint32 mask = crypto_uint32_bottombit_mask(b);

    for (i = 0; i < 12; ++i) f[i] ^= mask & (f[i] ^ g[i]);
}

/*
If r + carry*2^384 >= p, subtract p.
The first pass computes only the borrow of r - p, so no secret
temporary array is left on the stack.
*/
void fep384_reducesmall(fep384 r, const fep384 p, const crypto_uint64 carry) {

    crypto_uint64 pb = 0;
    crypto_uint32 mask;
    long long i;

    for (i = 0; i < 12; ++i) {
        pb += (crypto_uint64) p[i];
        pb = crypto_uint64_topbit_01((crypto_uint64) r[i] - pb);
    }
    mask = (crypto_uint32) ~crypto_uint64_topbit_mask(carry - pb);

    pb = 0;
    for (i = 0; i < 12; ++i) {
        crypto_uint64 word;
        pb += (crypto_uint64) (p[i] & mask);
        word = (crypto_uint64) r[i] - pb;
        r[i] = (crypto_uint32) word;
        pb = crypto_uint64_topbit_01(word);
    }
}

static const fep384 p = {0xffffffff, 0x00000000, 0x00000000, 0xffffffff,
                         0xfffffffe, 0xffffffff, 0xffffffff, 0xffffffff,
                         0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff};

/*
 * For B = 2^32, B^12 = 1 - B + B^3 + B^4 modulo p.
 * The product columns are at most 24*(B-1). Substituting from
 * high to low gives coefficients with negative weight at most 3
 * and positive weight at most 8, including the original low word.
 * Adding 96p makes the result nonnegative and below 288*B^12.
 */
static void reduce_product(fep384 out, crypto_int64 t[24]) {
    const crypto_int64 radix = (crypto_int64) 1 << 32;
    crypto_int64 carry = 0;
    int i;

    for (i = 23; i >= 12; --i) {
        t[i - 12] += t[i];
        t[i - 11] -= t[i];
        t[i - 9] += t[i];
        t[i - 8] += t[i];
    }

    /* Bias each column before shifting to keep the dividend positive.
       Subtract the same bias from its carry. */
    for (i = 0; i < 12; ++i) {
        crypto_int64 word = t[i] + 96 * (crypto_int64) p[i] + carry;
        out[i] = (crypto_uint32) word;
        carry = ((word + 96 * radix) >> 32) - 96;
    }

    /* The remaining high word is below 288. This fold leaves a
       representative below B^12 + 288*(B^12-p) < 2p. */
    t[0] = (crypto_int64) out[0] + carry;
    t[1] = (crypto_int64) out[1] - carry;
    t[3] = (crypto_int64) out[3] + carry;
    t[4] = (crypto_int64) out[4] + carry;
    t[2] = out[2];
    for (i = 5; i < 12; ++i) t[i] = out[i];

    carry = 0;
    for (i = 0; i < 12; ++i) {
        crypto_int64 word = t[i] + carry;
        out[i] = (crypto_uint32) word;
        carry = ((word + radix) >> 32) - 1;
    }
    fep384_reducesmall(out, p, (crypto_uint64) carry);
}

/*
 * For column k, sum the halves of products a[i]*b[k-i] separately.
 * The high halves contribute to the next column. Each resulting
 * coefficient fits the 24*(2^32-1) bound of reduce_product.
 * The literal column indices below let the compiler specialize loop
 * bounds and, for squaring, the diagonal test.
 */
static inline void column_mul(crypto_int64 *column, crypto_uint64 *carry,
                              const fep384 a, const fep384 b, int k) {
    crypto_uint64 low = *carry, high = 0;
    int first = k > 11 ? k - 11 : 0;
    int last = k < 11 ? k : 11;
    for (int i = first; i <= last; ++i) {
        crypto_uint64 word = (crypto_uint64) a[i] * b[k - i];
        low += (crypto_uint32) word;
        high += word >> 32;
    }
    *column = (crypto_int64) low;
    *carry = high;
}

void fep384_mul(fep384 out, const fep384 a, const fep384 b) {
    crypto_int64 product[24];
    crypto_uint64 carry = 0;

    column_mul(product + 0, &carry, a, b, 0);
    column_mul(product + 1, &carry, a, b, 1);
    column_mul(product + 2, &carry, a, b, 2);
    column_mul(product + 3, &carry, a, b, 3);
    column_mul(product + 4, &carry, a, b, 4);
    column_mul(product + 5, &carry, a, b, 5);
    column_mul(product + 6, &carry, a, b, 6);
    column_mul(product + 7, &carry, a, b, 7);
    column_mul(product + 8, &carry, a, b, 8);
    column_mul(product + 9, &carry, a, b, 9);
    column_mul(product + 10, &carry, a, b, 10);
    column_mul(product + 11, &carry, a, b, 11);
    column_mul(product + 12, &carry, a, b, 12);
    column_mul(product + 13, &carry, a, b, 13);
    column_mul(product + 14, &carry, a, b, 14);
    column_mul(product + 15, &carry, a, b, 15);
    column_mul(product + 16, &carry, a, b, 16);
    column_mul(product + 17, &carry, a, b, 17);
    column_mul(product + 18, &carry, a, b, 18);
    column_mul(product + 19, &carry, a, b, 19);
    column_mul(product + 20, &carry, a, b, 20);
    column_mul(product + 21, &carry, a, b, 21);
    column_mul(product + 22, &carry, a, b, 22);

    product[23] = (crypto_int64) carry;
    reduce_product(out, product);
    cleanup(product);
}

static inline void column_sq(crypto_int64 *column, crypto_uint64 *carry,
                             const fep384 a, int k) {
    crypto_uint64 low = 0, high = 0;
    int first = k > 11 ? k - 11 : 0;
    int middle = k / 2;
    for (int i = first; i < (k + 1) / 2; ++i) {
        crypto_uint64 word = (crypto_uint64) a[i] * a[k - i];
        low += (crypto_uint32) word;
        high += word >> 32;
    }
    low = 2 * low + *carry;
    high *= 2;
    if ((k & 1) == 0) {
        crypto_uint64 word = (crypto_uint64) a[middle] * a[middle];
        low += (crypto_uint32) word;
        high += word >> 32;
    }
    *column = (crypto_int64) low;
    *carry = high;
}

void fep384_sq(fep384 out, const fep384 a) {
    crypto_int64 product[24];
    crypto_uint64 carry = 0;

    column_sq(product + 0, &carry, a, 0);
    column_sq(product + 1, &carry, a, 1);
    column_sq(product + 2, &carry, a, 2);
    column_sq(product + 3, &carry, a, 3);
    column_sq(product + 4, &carry, a, 4);
    column_sq(product + 5, &carry, a, 5);
    column_sq(product + 6, &carry, a, 6);
    column_sq(product + 7, &carry, a, 7);
    column_sq(product + 8, &carry, a, 8);
    column_sq(product + 9, &carry, a, 9);
    column_sq(product + 10, &carry, a, 10);
    column_sq(product + 11, &carry, a, 11);
    column_sq(product + 12, &carry, a, 12);
    column_sq(product + 13, &carry, a, 13);
    column_sq(product + 14, &carry, a, 14);
    column_sq(product + 15, &carry, a, 15);
    column_sq(product + 16, &carry, a, 16);
    column_sq(product + 17, &carry, a, 17);
    column_sq(product + 18, &carry, a, 18);
    column_sq(product + 19, &carry, a, 19);
    column_sq(product + 20, &carry, a, 20);
    column_sq(product + 21, &carry, a, 21);
    column_sq(product + 22, &carry, a, 22);

    product[23] = (crypto_int64) carry;
    reduce_product(out, product);
    cleanup(product);
}

/*
o = (x * 2) % p;
*/
void fep384_mul2(fep384 o, const fep384 x) {

    crypto_uint64 u = 0;
    long long i;

    for (i = 0; i < 12; ++i) {
        u += (crypto_uint64) x[i] * 2ULL;
        o[i] = u & 0xffffffff;
        u >>= 32;
    }
    fep384_reducesmall(o, p, u);
}

/*
o = (x * 3) % p;
*/
void fep384_mul3(fep384 o, const fep384 a) {
    fep384 twice;
    fep384_mul2(twice, a);
    fep384_add(o, twice, a);
    cleanup(twice);
}

/*
o = (x * 6) % p;
*/
void fep384_mul6(fep384 o, const fep384 a) {
    fep384_mul3(o, a);
    fep384_mul2(o, o);
}

/*
o = (x + y) % p;
*/
void fep384_add(fep384 o, const fep384 x, const fep384 y) {

    crypto_uint64 u = 0;
    long long i;

    for (i = 0; i < 12; ++i) {
        u += (crypto_uint64) x[i] + (crypto_uint64) y[i];
        o[i] = u & 0xffffffff;
        u >>= 32;
    }
    fep384_reducesmall(o, p, u);
}

/*
o = (x - y) % p;
*/
void fep384_sub(fep384 o, const fep384 x, const fep384 y) {

    crypto_uint64 borrow = 0, carry = 0;
    crypto_uint32 mask;
    int i;

    for (i = 0; i < 12; ++i) {
        crypto_uint64 word = (crypto_uint64) x[i] - y[i] - borrow;
        o[i] = (crypto_uint32) word;
        borrow = crypto_uint64_topbit_01(word);
    }
    mask = crypto_uint32_bottombit_mask((crypto_uint32) borrow);
    for (i = 0; i < 12; ++i) {
        carry += (crypto_uint64) o[i] + (p[i] & mask);
        o[i] = (crypto_uint32) carry;
        carry >>= 32;
    }
}

static void sqn(fep384 out, const fep384 in, int n) {
    fep384_sq(out, in);
    while (--n > 0) fep384_sq(out, out);
}

/* m_k = in^(2^k-1). Append runs of bits to build p-2:
   255 ones, 0, 32 ones, 64 zeros, 30 ones, 0, 1. */
void fep384_inv(fep384 out, const fep384 in) {
    fep384 acc, m2, m15, m30, m32;

    fep384_sq(m2, in);
    fep384_mul(m2, m2, in);
    fep384_sq(acc, m2);
    fep384_mul(m15, acc, in); /* m3 */
    sqn(acc, m15, 3);
    fep384_mul(acc, acc, m15); /* m6 */
    sqn(m30, acc, 6);
    fep384_mul(acc, m30, acc); /* m12 */
    sqn(acc, acc, 3);
    fep384_mul(m15, acc, m15);

    sqn(m30, m15, 15);
    fep384_mul(m30, m30, m15);
    sqn(m32, m30, 2);
    fep384_mul(m32, m32, m2);

    sqn(acc, m30, 30);
    fep384_mul(acc, acc, m30); /* m60 */
    sqn(m2, acc, 60);
    fep384_mul(acc, m2, acc); /* m120 */
    sqn(m2, acc, 120);
    fep384_mul(acc, m2, acc); /* m240 */
    sqn(acc, acc, 15);
    fep384_mul(acc, acc, m15); /* m255 */

    sqn(acc, acc, 33);
    fep384_mul(acc, acc, m32);
    sqn(acc, acc, 94);
    fep384_mul(acc, acc, m30);
    sqn(acc, acc, 2);
    fep384_mul(out, acc, in);

    cleanup(acc);
    cleanup(m2);
    cleanup(m15);
    cleanup(m30);
    cleanup(m32);
}

/*
converts field-element into byte-array
*/
void fep384_tobytes(unsigned char *out, const fep384 in) {

    long long i;
    fep384 x;

    fep384_copy(x, in);
    fep384_reducesmall(x, p, 0);
    for (i = 0; i < 12; ++i)
        crypto_uint32_store_bigendian(out + 44 - 4 * i, x[i]);
    cleanup(x);
}

/*
converts byte-array into field-element
*/
void fep384_frombytes(fep384 out, const unsigned char *in) {

    long long i;

    for (i = 0; i < 12; ++i)
        out[i] = crypto_uint32_load_bigendian(in + 44 - 4 * i);
    fep384_reducesmall(out, p, 0);
}

int fep384_isnonzero(const fep384 f) {
    crypto_uint32 bits = 0;
    int i;
    for (i = 0; i < 12; ++i) bits |= f[i];
    return -(int) crypto_uint32_nonzero_01(bits);
}
