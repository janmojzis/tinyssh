/* Portable scalar Poly1305 implementation using a 32+32+32+32+2-bit layout,
 * add-last recurrence G = G*r + M, with a final H = G*r.
 * The first full block, when present, initializes G directly to M.
 * The loop processes subsequent full blocks in pairs, reducing only after the
 * second multiply-add using the correction 5Q = 4Q + Q.
 *
 * version 20261111
 */
#include "poly1305.h"
#include "crypto_uint32.h"
#include "crypto_uint64.h"

#ifdef poly1305_SCALAR32
/* clang-format off */

typedef crypto_uint32 u32;
typedef crypto_uint64 u64;
typedef struct {
    u32 limb[4];
    u64 top;
} fe32;

typedef struct {
    u32 r[4];
    u32 s[4];
} fe_key;

#define load32 crypto_uint32_load
#define store32 crypto_uint32_store

/* Form G*r+M and propagate the radix-32 carries without reducing the top.
 * load_block selects a message addend and full marks a full block.
 * The input top fits in u32. With wide = 0, it is at most 4 and
 * its products fit in u32. Each column fits in u64.
 */
static inline void fe_muladd(fe32 *h, const fe_key *k, const unsigned char *block,
                             u32 full, int load_block, int wide) {
    const u32 *r = k->r;
    const u32 *s = k->s;
    u32 h0 = h->limb[0], h1 = h->limb[1];
    u32 h2 = h->limb[2], h3 = h->limb[3], h4 = (u32) h->top;
    u64 d0 = 0, d1 = 0, d2 = 0, d3 = 0;
    u64 d4, c1, c2, c3;
    if (load_block) {
        d0 = load32(block);
        d1 = load32(block + 4);
        d2 = load32(block + 8);
        /* The full-block marker becomes bit 128 through d3's carry. */
        d3 = load32(block + 12) | ((u64) full << 32);
    }

    d0 += (u64) h0 * r[0] + (u64) h1 * s[3] + (u64) h2 * s[2] + (u64) h3 * s[1];
    d1 += (u64) h0 * r[1] + (u64) h1 * r[0] + (u64) h2 * s[3] + (u64) h3 * s[2] +
          (wide ? (u64) h4 * s[1] : (u32) (h4 * s[1]));
    d2 += (u64) h0 * r[2] + (u64) h1 * r[1] + (u64) h2 * r[0] + (u64) h3 * s[3] +
          (wide ? (u64) h4 * s[2] : (u32) (h4 * s[2]));
    d3 += (u64) h0 * r[3] + (u64) h1 * r[2] + (u64) h2 * r[1] + (u64) h3 * r[0] +
          (wide ? (u64) h4 * s[3] : (u32) (h4 * s[3]));
    d4 = wide ? (u64) h4 * r[0] : (u32) (h4 * r[0]);

    /* Add the high half of each column to the low half of the next.
     * Only the carry from that sum propagates to the following limb.
     */
    c1 = (u64) (u32) d1 + (d0 >> 32);
    c2 = (u64) (u32) d2 + (d1 >> 32) + (c1 >> 32);
    c3 = (u64) (u32) d3 + (d2 >> 32) + (c2 >> 32);
    h->limb[0] = (u32) d0;
    h->limb[1] = (u32) c1;
    h->limb[2] = (u32) c2;
    h->limb[3] = (u32) c3;
    h->top = d4 + (d3 >> 32) + (c3 >> 32);
}

/* With Q = top >> 2, keep top & 3 and fold 5Q = 4Q + Q into the low
 * limbs because 2^130 is congruent to 5 modulo 2^130 - 5.
 * The single-block and final paths have top < 2^31, so the narrow
 * correction fits in u32. The second block of a pair needs the wide path.
 * Both paths leave top <= 4.
 */
static inline void fe_squeeze(fe32 *h, int wide) {
    u64 correction;
    u32 h0 = h->limb[0], h1 = h->limb[1];
    u32 h2 = h->limb[2], h3 = h->limb[3];
    u32 low, high, t0, carry0, b1, t1, carry1, t2, t3;

    if (wide) {
        correction = /* 4Q */ (h->top & ~(u64) 3) + /* Q */ (h->top >> 2);
    } else {
        u32 top = (u32) h->top;
        correction = /* 4Q */ (top & ~(u32) 3) + /* Q */ (top >> 2);
    }
    /* Add one word at a time. An unsigned sum wraps iff it is smaller
     * than the operand that received the addend.
     */
    low = (u32) correction;
    high = (u32) (correction >> 32);
    t0 = h0 + low;
    carry0 = t0 < h0;
    b1 = h1 + high;
    t1 = b1 + carry0;
    carry1 = (b1 < h1) | (t1 < b1);
    t2 = h2 + carry1;
    t3 = h3 + (t2 < h2);
    h->limb[0] = t0;
    h->limb[1] = t1;
    h->limb[2] = t2;
    h->limb[3] = t3;
    h->top = (h->top & 3) + (t3 < h3);
}

/* Select the low 128 bits of h+5 if bit 130 of h+5 is set (h >= p).
 * The top limb is used only for this test. The tag uses the low 128 bits.
 */
static inline void fe_freeze(u32 limb[4], u32 top) {
    u64 g0 = (u64) limb[0] + 5;
    u64 g1 = (u64) limb[1] + (g0 >> 32);
    u64 g2 = (u64) limb[2] + (g1 >> 32);
    u64 g3 = (u64) limb[3] + (g2 >> 32);
    u32 g4 = top + (u32) (g3 >> 32);
    u32 mask = crypto_uint32_bitmod_mask(g4, 2);
    limb[0] ^= mask & (limb[0] ^ (u32) g0);
    limb[1] ^= mask & (limb[1] ^ (u32) g1);
    limb[2] ^= mask & (limb[2] ^ (u32) g2);
    limb[3] ^= mask & (limb[3] ^ (u32) g3);
}

void poly1305_scalar32(unsigned char *out, const unsigned char *m,
                       long long n, const unsigned char *key) {
    fe_key k = {
        .r = {
            load32(key) & 0x0fffffffU,
            load32(key + 4) & 0x0ffffffcU,
            load32(key + 8) & 0x0ffffffcU,
            load32(key + 12) & 0x0ffffffcU
        }
    };
    fe32 h = {{0}, 0};
    u64 t0, t1, t2, t3;

    /* s[i] = 5*r[i]/4. Clamping makes r[1..3] divisible by 4. */
    k.s[1] = k.r[1] + (k.r[1] >> 2);
    k.s[2] = k.r[2] + (k.r[2] >> 2);
    k.s[3] = k.r[3] + (k.r[3] >> 2);

    if (n >= 16) {
        /* With G initially zero, the first update is G = M. */
        h.limb[0] = load32(m);
        h.limb[1] = load32(m + 4);
        h.limb[2] = load32(m + 8);
        h.limb[3] = load32(m + 12);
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
    fe_freeze(h.limb, (u32) h.top);

    t0 = (u64) h.limb[0] + load32(key + 16);
    t1 = (u64) h.limb[1] + load32(key + 20) + (t0 >> 32);
    t2 = (u64) h.limb[2] + load32(key + 24) + (t1 >> 32);
    t3 = (u64) h.limb[3] + load32(key + 28) + (t2 >> 32);
    store32(out, (u32) t0);
    store32(out + 4, (u32) t1);
    store32(out + 8, (u32) t2);
    store32(out + 12, (u32) t3);
}

/* clang-format on */
#endif
