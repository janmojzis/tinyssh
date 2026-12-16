/* Portable scalar Poly1305 implementation using a 64+64+2-bit layout,
 * add-last recurrence G = G*r + M, with a final H = G*r.
 * The first full block, when present, initializes G directly to M.
 * The loop processes subsequent full blocks in pairs (lazy2), reducing
 * only after the second multiply-add using the correction 5Q = 4Q + Q.
 */
#include "poly1305.h"
#include "crypto_uint64.h"

#ifdef poly1305_SCALAR64
/* clang-format off */

typedef crypto_uint64 u64;
typedef unsigned __int128 u128;

typedef struct {
    u64 limb[2];
    u128 top;
} fe64;

typedef struct {
    u64 r[2];
    u64 s1;
} fe_key;

#define load64 crypto_uint64_load
#define store64 crypto_uint64_store

/* Form G*r+M and propagate the radix-64 carries without reducing the top.
 * load_block selects a message addend and full marks a full block.
 * The message and full-block marker are added after the column carries.
 * The input top fits in one word. With wide = 0, it is at most 4 and
 * its products fit in one word. The wide path returns a two-word top.
 */
__attribute__((always_inline))
static inline void fe_muladd(fe64 *h, const fe_key *k, const unsigned char *block,
                             u64 full, int load_block, int wide) {
    u64 h0 = h->limb[0], h1 = h->limb[1], h2 = (u64) h->top;
    u64 r0 = k->r[0], r1 = k->r[1], s1 = k->s1;
    u128 d0 = (u128) h0 * r0 + (u128) h1 * s1;
    u128 d1 = (u128) h0 * r1 + (u128) h1 * r0 +
              (wide ? (u128) h2 * s1 : (u64) (h2 * s1));
    d1 += (u64) (d0 >> 64);
    u128 lo = (u64) d0;
    u128 hi = (u64) d1;
    u128 top = (wide ? (u128) h2 * r0 : (u64) (h2 * r0)) + (u64) (d1 >> 64);

    if (load_block) {
        lo += load64(block);
        hi += (u128) load64(block + 8) + (u64) (lo >> 64);
        top += full + (u64) (hi >> 64);
    }

    h->limb[0] = (u64) lo;
    h->limb[1] = (u64) hi;
    h->top = top;
}

/* With Q = top >> 2, keep top & 3 and fold 5Q = 4Q + Q into the low
 * limbs because 2^130 is congruent to 5 modulo 2^130 - 5.
 * The wide path adds 4Q and Q separately. Both paths leave top <= 4:
 * top < 2^124 gives 5Q < 2^125, so limbs + 5Q < 2^129 and the carries
 * out of bit 128 from the two additions together are at most 1.
 */
__attribute__((always_inline))
static inline void fe_squeeze(fe64 *h, int wide) {
    u128 t0 = h->limb[0];
    u128 t1 = h->limb[1];
    u64 top = (u64) h->top & 3;
    u128 correction;
    if (wide) {
        u128 four_q = h->top & ~(u128) 3;
        t0 += (u64) four_q;
        t1 += (u128) (u64) (four_q >> 64) + (u64) (t0 >> 64);
        top += (u64) (t1 >> 64);
        correction = h->top >> 2;
    } else {
        correction = 5 * ((u64) h->top >> 2);
    }

    t0 = (u128) (u64) t0 + (u64) correction;
    t1 = (u128) (u64) t1 + (u64) (correction >> 64) + (u64) (t0 >> 64);
    h->limb[0] = (u64) t0;
    h->limb[1] = (u64) t1;
    h->top = top + (u64) (t1 >> 64);
}

/* Select the low 128 bits of h+5 if bit 130 of h+5 is set (h >= p).
 * The top limb is used only for this test. The tag uses the low 128 bits.
 */
static inline void fe_freeze(u64 limb[2], u64 top) {
    u128 g0 = (u128) limb[0] + 5;
    u128 g1 = (u128) limb[1] + (u64) (g0 >> 64);
    u64 g2 = top + (u64) (g1 >> 64);
    u64 mask = crypto_uint64_bitmod_mask(g2, 2);
    limb[0] ^= mask & (limb[0] ^ (u64) g0);
    limb[1] ^= mask & (limb[1] ^ (u64) g1);
}

void poly1305_scalar64(unsigned char *out, const unsigned char *m,
                       long long n, const unsigned char *key) {
    fe_key k = {
        .r = {
            load64(key) & 0x0ffffffc0fffffffULL,
            load64(key + 8) & 0x0ffffffc0ffffffcULL
        }
    };
    /* s[1] = 5*r[1]/4. Clamping makes r[1] divisible by 4. */
    k.s1 = k.r[1] + (k.r[1] >> 2);
    fe64 h = {{0}, 0};

    if (n >= 16) {
        /* G is zero before the first block, so the first update is G = M. */
        h.limb[0] = load64(m);
        h.limb[1] = load64(m + 8);
        h.top = 1;
        m += 16;
        n -= 16;
    }

    while (n >= 32) {
        fe_muladd(&h, &k, m, 1, 1, 0);
        fe_muladd(&h, &k, m + 16, 1, 1, 1);
        fe_squeeze(&h, 1);
        m += 32;
        n -= 32;
    }
    if (n >= 16) {
        fe_muladd(&h, &k, m, 1, 1, 0);
        fe_squeeze(&h, 0);
        m += 16;
        n -= 16;
    }
    if (n > 0) {
        unsigned char tail[16] = {0};
        for (long long i = 0; i < n; ++i) tail[i] = m[i];
        tail[n] = 1;
        fe_muladd(&h, &k, tail, 0, 1, 0);
        fe_squeeze(&h, 0);
    }

    fe_muladd(&h, &k, 0, 0, 0, 0);
    fe_squeeze(&h, 0);
    fe_freeze(h.limb, (u64) h.top);

    u128 t0 = (u128) h.limb[0] + load64(key + 16);
    u128 t1 = (u128) h.limb[1] + load64(key + 24) + (u64) (t0 >> 64);
    store64(out, (u64) t0);
    store64(out + 8, (u64) t1);
}

/* clang-format on */
#endif
