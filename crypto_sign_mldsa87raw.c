/* Raw ML-DSA-87, following FIPS 204. Polynomials use residues in [0, Q). */
#include <limits.h>

#include "cleanup.h"
#include "crypto_declassify.h"
#include "crypto_sign_mldsa87raw.h"
#include "crypto_sort_uint32.h"
#include "crypto_uint32.h"
#include "crypto_uint64.h"
#include "crypto_xof_shake128.h"
#include "crypto_xof_shake256.h"
#include "randombytes.h"

#define N 256
#define Q 8380417
#define K 8
#define L 7
#define D 13
#define ROOT 1753
#define INVERSE_N 8347681
#define ETA 2
#define TAU 60
#define BETA (TAU * ETA)
#define GAMMA1 (1 << 19)
#define GAMMA2 ((Q - 1) / 32)
#define OMEGA 75
#define SEED_BYTES 32
#define HASH_BYTES 64
#define CHALLENGE_BYTES 64
#define T0_BIAS (1 << (D - 1))
#define T1_BYTES (N * 10 / 8)
#define Z_BITS 20
#define Z_BYTES (N * Z_BITS / 8)
#define W1_BITS 4
#define W1_BYTES (N * W1_BITS / 8)
#define HIGH_MODULUS ((Q - 1) / (2 * GAMMA2))
#define HINT_OFFSET (CHALLENGE_BYTES + L * Z_BYTES)

/* FIPS 204 Appendix C bounds the XOF output for rejection sampling. */
#define MATRIX_XOF_BYTES 894
#define SECRET_XOF_BYTES 481
#define CHALLENGE_XOF_BYTES 221
#define MAX_SIGN_ATTEMPTS 821

#define SIGN_BYTES 8
#define POSITION_BYTES (CHALLENGE_XOF_BYTES - SIGN_BYTES)

_Static_assert(SEED_BYTES + K * T1_BYTES == crypto_sign_mldsa87raw_PUBLICKEYBYTES,
               "ML-DSA-87 public key size mismatch");
_Static_assert(HINT_OFFSET + OMEGA + K == crypto_sign_mldsa87raw_BYTES,
               "ML-DSA-87 signature size mismatch");
_Static_assert(SEED_BYTES == crypto_sign_mldsa87raw_SECRETKEYBYTES,
               "ML-DSA-87 seed size mismatch");

typedef struct {
    crypto_uint32 coeff[N];
} poly;

struct signing_key {
    unsigned char rho[SEED_BYTES];
    unsigned char key[SEED_BYTES];
    unsigned char tr[HASH_BYTES];
};

/* The cache lives for one signing call. A is public, the NTT vectors are
 * secret. Key generation can expand one row at a time without the cache. */
struct signing_cache {
    poly matrix[K][L];
    poly s1[L];
    poly s2[K];
    poly t0[K];
};

/* Field arithmetic. reduce_once takes an input below 2Q. */
static crypto_uint32 reduce_once(crypto_uint32 x) {
    crypto_uint32 r = x - Q;
    return r + (Q & crypto_uint32_topbit_mask(r));
}

static crypto_uint32 add_mod(crypto_uint32 a, crypto_uint32 b) {
    return reduce_once(a + b);
}
static crypto_uint32 sub_mod(crypto_uint32 a, crypto_uint32 b) {
    return reduce_once(a + Q - b);
}

static inline crypto_uint32 reduce_product(crypto_uint64 x) {
    /* x < 2^49. Since 2^46 = 8396807*Q + 49145, truncating x by
     * 22 bits and using the reciprocal underestimates x/Q by less than
     * (2^22 + 8*49145)/Q < 1. The remainder is below 2Q. */
    crypto_uint64 quotient = ((x >> 22) * 8396807) >> 24;
    return reduce_once((crypto_uint32) (x - quotient * Q));
}

static inline crypto_uint32 mul_mod(crypto_uint32 a, crypto_uint32 b) {
    return reduce_product((crypto_uint64) a * b);
}

static crypto_uint32 magnitude(crypto_uint32 x) {
    return crypto_uint32_min(x, Q - x);
}

static unsigned norm_exceeds(const poly *p, crypto_uint32 bound) {
    unsigned result = 0;
    for (long long i = 0; i < N; ++i)
        result |= crypto_uint32_leq_01(bound, magnitude(p->coeff[i]));
    return result;
}

/* FIPS 204 uses the powers of ROOT in eight-bit bit-reversed order. */
static void ntt_roots(crypto_uint32 roots[N]) {
    crypto_uint32 power = 1;
    for (long long i = 0; i < N; ++i) {
        long long reversed = 0;
        for (long long bit = 0; bit < 8; ++bit)
            reversed = (reversed << 1) | ((i >> bit) & 1);
        roots[reversed] = power;
        power = mul_mod(power, ROOT);
    }
}

static void ntt(poly *p, const crypto_uint32 roots[N]) {
    long long k = 1;
    for (long long len = N / 2; len > 0; len /= 2) {
        for (long long start = 0; start < N; start += 2 * len) {
            crypto_uint32 root = roots[k++];
            for (long long j = start; j < start + len; ++j) {
                crypto_uint32 a = p->coeff[j];
                crypto_uint32 b = mul_mod(root, p->coeff[j + len]);
                p->coeff[j] = add_mod(a, b);
                p->coeff[j + len] = sub_mod(a, b);
            }
        }
    }
}

static void inverse_ntt(poly *p, const crypto_uint32 roots[N]) {
    long long k = N;
    for (long long len = 1; len < N; len *= 2) {
        for (long long start = 0; start < N; start += 2 * len) {
            crypto_uint32 root = Q - roots[--k];
            for (long long j = start; j < start + len; ++j) {
                crypto_uint32 a = p->coeff[j];
                crypto_uint32 b = p->coeff[j + len];
                p->coeff[j] = add_mod(a, b);
                p->coeff[j + len] = mul_mod(root, sub_mod(a, b));
            }
        }
    }
    for (long long i = 0; i < N; ++i)
        p->coeff[i] = mul_mod(p->coeff[i], INVERSE_N);
}

/* Pack the coefficients little-endian. A nonzero bias selects the signed
 * encoding, in which the encoded integer is bias minus the coefficient. */
static void poly_pack(unsigned char *out, const poly *p, long long bits,
                      crypto_uint32 bias) {
    crypto_uint32 buffer = 0;
    long long used = 0;
    for (long long i = 0; i < N; ++i) {
        crypto_uint32 x = p->coeff[i];
        if (bias) x = sub_mod(bias, x);
        buffer |= x << used;
        used += bits;
        while (used >= 8) {
            *out++ = (unsigned char) buffer;
            buffer >>= 8;
            used -= 8;
        }
    }
}

static void poly_unpack(poly *p, const unsigned char *in, long long bits,
                        crypto_uint32 bias) {
    crypto_uint32 buffer = 0;
    crypto_uint32 mask = (1u << bits) - 1;
    long long used = 0;
    for (long long i = 0; i < N; ++i) {
        crypto_uint32 x;
        while (used < bits) {
            buffer |= (crypto_uint32) *in++ << used;
            used += 8;
        }
        x = buffer & mask;
        p->coeff[i] = bias ? sub_mod(bias, x) : x;
        buffer >>= bits;
        used -= bits;
    }
}

static void hints_pack(unsigned char out[OMEGA + K],
                       unsigned char hints[K][N]) {
    long long used = 0;
    for (long long i = 0; i < OMEGA + K; ++i) out[i] = 0;
    for (long long row = 0; row < K; ++row) {
        for (long long i = 0; i < N; ++i)
            if (hints[row][i]) out[used++] = (unsigned char) i;
        out[OMEGA + row] = (unsigned char) used;
    }
}

static int hints_unpack(unsigned char hints[K][N],
                        const unsigned char in[OMEGA + K]) {
    long long used = 0;
    for (long long row = 0; row < K; ++row)
        for (long long i = 0; i < N; ++i) hints[row][i] = 0;
    for (long long row = 0; row < K; ++row) {
        long long end = in[OMEGA + row];
        if (end < used || end > OMEGA) return -1;
        for (long long i = used; i < end; ++i) {
            if (i > used && in[i] <= in[i - 1]) return -1;
            hints[row][in[i]] = 1;
        }
        used = end;
    }
    for (long long i = used; i < OMEGA; ++i)
        if (in[i]) return -1;
    return 0;
}

/* Expand one entry of A in NTT order from rho || column || row. */
static int sample_matrix(poly *p, const unsigned char rho[SEED_BYTES],
                         long long row, long long column) {
    unsigned char input[SEED_BYTES + 2], bytes[MATRIX_XOF_BYTES];
    long long count = 0;
    for (long long i = 0; i < SEED_BYTES; ++i) input[i] = rho[i];
    input[SEED_BYTES] = (unsigned char) column;
    input[SEED_BYTES + 1] = (unsigned char) row;
    crypto_xof_shake128(bytes, sizeof bytes, input, sizeof input);

    for (long long i = 0; i + 2 < MATRIX_XOF_BYTES && count < N; i += 3) {
        crypto_uint32 x = bytes[i] | ((crypto_uint32) bytes[i + 1] << 8) |
                          ((crypto_uint32) (bytes[i + 2] & 127) << 16);
        if (x < Q) p->coeff[count++] = x;
    }
    cleanup(input);
    cleanup(bytes);
    return count == N ? 0 : -1;
}

static void expand_nonce(unsigned char *out, long long outlen,
                         const unsigned char seed[HASH_BYTES],
                         long long nonce) {
    unsigned char input[HASH_BYTES + 2];
    for (long long i = 0; i < HASH_BYTES; ++i) input[i] = seed[i];
    input[HASH_BYTES] = (unsigned char) nonce;
    input[HASH_BYTES + 1] = (unsigned char) (nonce >> 8);
    crypto_xof_shake256(out, outlen, input, sizeof input);
    cleanup(input);
}

static int sample_secret(poly *p, const unsigned char seed[HASH_BYTES],
                         long long nonce) {
    unsigned char bytes[SECRET_XOF_BYTES];
    crypto_uint32 candidates[2 * SECRET_XOF_BYTES];
    expand_nonce(bytes, sizeof bytes, seed, nonce);

    /* Sort by nibble position with rejected candidates at the end.
     * The sorting network visits the same addresses for every seed. */
    for (long long i = 0; i < 2 * SECRET_XOF_BYTES; ++i) {
        crypto_uint32 x = (bytes[i / 2] >> (4 * (i % 2))) & 15u;
        candidates[i] = ((crypto_uint32) i << 4) | x |
                        crypto_uint32_equal_mask(x, 15);
    }
    crypto_sort_uint32(candidates, 2 * SECRET_XOF_BYTES);

    for (long long i = 0; i < N; ++i) {
        crypto_uint32 x = candidates[i] & 15u;
        /* For a nibble, (205*x) >> 10 equals floor(x/5). */
        p->coeff[i] = sub_mod(ETA, x - 5 * ((205 * x) >> 10));
    }
    /* Only exhaustion of the full FIPS 204 sampling bound is observable. */
    int exhausted = (int) crypto_uint32_topbit_01(candidates[N - 1]);
    crypto_declassify(&exhausted, sizeof exhausted);
    cleanup(candidates);
    cleanup(bytes);
    return -exhausted;
}

static void sample_mask(poly *p, const unsigned char seed[HASH_BYTES],
                        long long nonce) {
    unsigned char packed[Z_BYTES];
    expand_nonce(packed, sizeof packed, seed, nonce);
    poly_unpack(p, packed, Z_BITS, GAMMA1);
    cleanup(packed);
}

static int sample_challenge(poly *p,
                            const unsigned char seed[CHALLENGE_BYTES]) {
    unsigned char bytes[CHALLENGE_XOF_BYTES];
    crypto_uint32 candidates[POSITION_BYTES];
    crypto_uint32 accepted = 0;
    for (long long i = 0; i < N; ++i) p->coeff[i] = 0;
    crypto_xof_shake256(bytes, sizeof bytes, seed, CHALLENGE_BYTES);

    /* Each accepted byte advances the SampleInBall bound by one.
     * Sort by stream position, with rejected bytes at the end. */
    for (crypto_uint32 k = 0; k < POSITION_BYTES; ++k) {
        crypto_uint32 x = bytes[SIGN_BYTES + k];
        crypto_uint32 take = crypto_uint32_smaller_mask(accepted, TAU) &
                             crypto_uint32_leq_mask(x, N - TAU + accepted);
        candidates[k] = (k << 8) | x | ~take;
        accepted += take & 1u;
    }
    crypto_sort_uint32(candidates, POSITION_BYTES);

    for (crypto_uint32 i = N - TAU; i < N; ++i) {
        crypto_uint32 sign_index = i - (N - TAU);
        /* A rejected entry gives j == 255, so the loop below makes no move. */
        crypto_uint32 j = candidates[sign_index] & 255u;
        crypto_uint32 sign =
            sub_mod(1, 2 * ((bytes[sign_index / 8] >> (sign_index % 8)) & 1u));
        crypto_uint32 moved = sign;

        /* For j < i, move the old coefficient to i and install the sign
         * at j. For j == i, install the sign directly at i. */
        for (crypto_uint32 k = 0; k < i; ++k) {
            crypto_uint32 match = crypto_uint32_equal_mask(k, j);
            crypto_uint32 old = p->coeff[k];
            moved ^= match & (moved ^ old);
            p->coeff[k] = old ^ (match & (old ^ sign));
        }
        p->coeff[i] = moved;
    }
    int exhausted = (int) crypto_uint32_topbit_01(candidates[TAU - 1]);
    crypto_declassify(&exhausted, sizeof exhausted);
    cleanup(candidates);
    cleanup(bytes);
    return -exhausted;
}

static int sample_matrix_row(poly entries[L],
                             const unsigned char rho[SEED_BYTES],
                             long long row) {
    for (long long col = 0; col < L; ++col)
        if (sample_matrix(&entries[col], rho, row, col) != 0) return -1;
    return 0;
}

static void matrix_row_product(poly *out, const poly entries[L],
                               const poly vector[L]) {
    for (long long i = 0; i < N; ++i) {
        crypto_uint64 sum = 0;
        /* L*Q^2 < 2^49, so reduce once per dot product. */
        for (long long col = 0; col < L; ++col)
            sum += (crypto_uint64) entries[col].coeff[i] * vector[col].coeff[i];
        out->coeff[i] = reduce_product(sum);
    }
}

static void poly_product(poly *out, const poly *a, const poly *b) {
    for (long long i = 0; i < N; ++i)
        out->coeff[i] = mul_mod(a->coeff[i], b->coeff[i]);
}

static crypto_uint32 high_bits(crypto_uint32 a) {
    /* Round to the nearest multiple of 2*GAMMA2, with ties rounded down.
     * This unsigned formula is from the Dilithium reference for ML-DSA-87. */
    crypto_uint32 rounded = (a + 127) >> 7;
    return ((1025 * rounded + (1u << 21)) >> 22) & 15u;
}

static crypto_uint32 low_bits(crypto_uint32 a, crypto_uint32 high) {
    return sub_mod(a, high * (2 * GAMMA2));
}

static void hash_public_key(unsigned char tr[HASH_BYTES],
                            const unsigned char *pk) {
    crypto_xof_shake256(tr, HASH_BYTES, pk, crypto_sign_mldsa87raw_PUBLICKEYBYTES);
}

/* Hash tr followed by the bytes supplied to the internal ML-DSA algorithm. */
static void hash_message(unsigned char mu[HASH_BYTES],
                         const unsigned char tr[HASH_BYTES],
                         unsigned char *input, long long mlen) {
    for (long long i = 0; i < HASH_BYTES; ++i) input[i] = tr[i];
    crypto_xof_shake256(mu, HASH_BYTES, input, HASH_BYTES + mlen);
}

/* FIPS 204 Algorithm 6. Save the NTT vectors when preparing to sign. */
static int expand_key(struct signing_key *key, struct signing_cache *cache,
                      unsigned char *pk, const unsigned char seed[SEED_BYTES],
                      const crypto_uint32 roots[N]) {
    unsigned char input[SEED_BYTES + 2];
    unsigned char expanded[2 * SEED_BYTES + HASH_BYTES];
    poly s1[L], entries[L], s2, t, t0;
    int result = -1;

    for (long long i = 0; i < SEED_BYTES; ++i) input[i] = seed[i];
    input[SEED_BYTES] = K;
    input[SEED_BYTES + 1] = L;
    crypto_xof_shake256(expanded, sizeof expanded, input, sizeof input);
    cleanup(input);

    for (long long i = 0; i < SEED_BYTES; ++i) key->rho[i] = expanded[i];
    crypto_declassify(key->rho, sizeof key->rho);
    for (long long i = 0; i < SEED_BYTES; ++i) pk[i] = key->rho[i];
    for (long long i = 0; i < SEED_BYTES; ++i)
        key->key[i] = expanded[SEED_BYTES + HASH_BYTES + i];
    for (long long i = 0; i < L; ++i) {
        if (sample_secret(&s1[i], expanded + SEED_BYTES, i) != 0) goto done;
        ntt(&s1[i], roots);
        if (cache) cache->s1[i] = s1[i];
    }
    for (long long row = 0; row < K; ++row) {
        poly *matrix_row = cache ? cache->matrix[row] : entries;
        if (sample_secret(&s2, expanded + SEED_BYTES, L + row) != 0) goto done;
        if (sample_matrix_row(matrix_row, key->rho, row) != 0) goto done;
        matrix_row_product(&t, matrix_row, s1);
        inverse_ntt(&t, roots);
        for (long long i = 0; i < N; ++i) {
            crypto_uint32 a = add_mod(t.coeff[i], s2.coeff[i]);
            crypto_uint32 high = (a + T0_BIAS - 1) >> D;
            t0.coeff[i] = sub_mod(a, high << D);
            t.coeff[i] = high;
        }
        poly_pack(pk + SEED_BYTES + row * T1_BYTES, &t, 10, 0);
        if (cache) {
            ntt(&s2, roots);
            ntt(&t0, roots);
            cache->s2[row] = s2;
            cache->t0[row] = t0;
        }
    }
    hash_public_key(key->tr, pk);
    result = 0;
done:
    cleanup(s1);
    cleanup(s2.coeff);
    cleanup(t.coeff);
    cleanup(t0.coeff);
    cleanup(expanded);
    return result;
}

struct signing_attempt {
    poly z[L];
    unsigned char hints[K][N];
    unsigned char challenge[CHALLENGE_BYTES];
};

/* FIPS 204 Algorithm 7, one iteration. Return 0 on acceptance, 1 for a
 * signing retry, or -1 on sampler exhaustion. */
static int sign_attempt(struct signing_attempt *a,
                        const struct signing_cache *cache,
                        const unsigned char mu[HASH_BYTES],
                        const unsigned char seed[HASH_BYTES], long long nonce,
                        const crypto_uint32 roots[N]) {
    poly challenge, w[K], scratch, cs2, ct0;
    unsigned char input[HASH_BYTES + K * W1_BYTES];
    unsigned reject = 0, hint_count = 0;
    int result = -1;

    for (long long col = 0; col < L; ++col) {
        sample_mask(&a->z[col], seed, nonce + col);
        ntt(&a->z[col], roots);
    }
    for (long long i = 0; i < HASH_BYTES; ++i) input[i] = mu[i];
    /* Keep the full rows of w = A*y for hint generation. */
    for (long long row = 0; row < K; ++row) {
        matrix_row_product(&w[row], cache->matrix[row], a->z);
        inverse_ntt(&w[row], roots);
        for (long long i = 0; i < N; ++i)
            scratch.coeff[i] = high_bits(w[row].coeff[i]);
        poly_pack(input + HASH_BYTES + row * W1_BYTES, &scratch, W1_BITS, 0);
    }
    crypto_xof_shake256(a->challenge, sizeof a->challenge, input, sizeof input);
    if (sample_challenge(&challenge, a->challenge) != 0) goto done;
    ntt(&challenge, roots);

    for (long long row = 0; row < K; ++row) {
        poly_product(&cs2, &challenge, &cache->s2[row]);
        poly_product(&ct0, &challenge, &cache->t0[row]);
        inverse_ntt(&cs2, roots);
        inverse_ntt(&ct0, roots);
        reject |= norm_exceeds(&ct0, GAMMA2);

        for (long long i = 0; i < N; ++i) {
            crypto_uint32 r = sub_mod(w[row].coeff[i], cs2.coeff[i]);
            crypto_uint32 high = high_bits(r);
            crypto_uint32 low = low_bits(r, high);
            crypto_uint32 hint = crypto_uint32_unequal_01(
                high, high_bits(add_mod(r, ct0.coeff[i])));
            reject |= crypto_uint32_leq_01(GAMMA2 - BETA, magnitude(low));
            a->hints[row][i] = (unsigned char) hint;
            hint_count += hint;
        }
    }
    for (long long col = 0; col < L; ++col) {
        for (long long i = 0; i < N; ++i)
            a->z[col].coeff[i] = add_mod(
                a->z[col].coeff[i],
                mul_mod(challenge.coeff[i], cache->s1[col].coeff[i]));
        inverse_ntt(&a->z[col], roots);
        reject |= norm_exceeds(&a->z[col], GAMMA1 - BETA);
    }
    reject |= crypto_uint32_smaller_01(OMEGA, hint_count);
    crypto_declassify(&reject, sizeof reject);
    result = (int) reject;
done:
    cleanup(input);
    cleanup(challenge.coeff);
    cleanup(w);
    cleanup(scratch.coeff);
    cleanup(cs2.coeff);
    cleanup(ct0.coeff);
    return result;
}

static int sign_internal(unsigned char *sig, const struct signing_key *key,
                         const struct signing_cache *cache,
                         const crypto_uint32 roots[N],
                         const unsigned char mu[HASH_BYTES],
                         const unsigned char rnd[SEED_BYTES]) {
    struct signing_attempt attempt;
    unsigned char input[2 * SEED_BYTES + HASH_BYTES];
    unsigned char seed[HASH_BYTES];
    int result = -1;

    for (long long i = 0; i < SEED_BYTES; ++i) input[i] = key->key[i];
    for (long long i = 0; i < SEED_BYTES; ++i) input[SEED_BYTES + i] = rnd[i];
    for (long long i = 0; i < HASH_BYTES; ++i) input[2 * SEED_BYTES + i] = mu[i];
    crypto_xof_shake256(seed, sizeof seed, input, sizeof input);
    cleanup(input);

    for (long long attempt_index = 0; attempt_index < MAX_SIGN_ATTEMPTS;
         ++attempt_index) {
        int status = sign_attempt(&attempt, cache, mu, seed, attempt_index * L,
                                  roots);
        if (status < 0) break;
        if (status != 0) continue;
        for (long long i = 0; i < CHALLENGE_BYTES; ++i)
            sig[i] = attempt.challenge[i];
        for (long long col = 0; col < L; ++col)
            poly_pack(sig + CHALLENGE_BYTES + col * Z_BYTES, &attempt.z[col],
                      Z_BITS, GAMMA1);
        crypto_declassify(attempt.hints, sizeof attempt.hints);
        hints_pack(sig + HINT_OFFSET, attempt.hints);
        crypto_declassify(sig, crypto_sign_mldsa87raw_BYTES);
        result = 0;
        break;
    }
    cleanup_(&attempt, sizeof attempt);
    cleanup(seed);
    return result;
}

int crypto_sign_mldsa87raw_keypair(unsigned char *pk, unsigned char *sk) {
    struct signing_key key;
    crypto_uint32 roots[N];
    int result;

    ntt_roots(roots);
    do {
        randombytes(sk, SEED_BYTES);
        result = expand_key(&key, 0, pk, sk, roots);
        cleanup_(&key, sizeof key);
    } while (result != 0);

    crypto_declassify(pk, crypto_sign_mldsa87raw_PUBLICKEYBYTES);
    return 0;
}

int crypto_sign_mldsa87raw(unsigned char *sm, long long *smlen,
                           const unsigned char *m, long long mlen,
                           const unsigned char *sk) {
    struct signing_key key;
    struct signing_cache cache;
    crypto_uint32 roots[N];
    unsigned char pk[crypto_sign_mldsa87raw_PUBLICKEYBYTES];
    unsigned char mu[HASH_BYTES], rnd[SEED_BYTES];
    int result;

    *smlen = 0;
    if (mlen < 0 || mlen > LLONG_MAX - crypto_sign_mldsa87raw_BYTES ||
        (mlen && !m))
        return -1;

    ntt_roots(roots);
    result = expand_key(&key, &cache, pk, sk, roots);
    if (result == 0) {
        unsigned char *message = sm + crypto_sign_mldsa87raw_BYTES;
        for (long long i = mlen - 1; i >= 0; --i) message[i] = m[i];
        hash_message(mu, key.tr, message - HASH_BYTES, mlen);
        randombytes(rnd, sizeof rnd);
        result = sign_internal(sm, &key, &cache, roots, mu, rnd);
        if (result == 0)
            *smlen = mlen + crypto_sign_mldsa87raw_BYTES;
        else
            for (long long i = 0; i < mlen + crypto_sign_mldsa87raw_BYTES; ++i)
                sm[i] = 0;
        cleanup(mu);
        cleanup(rnd);
    }
    cleanup_(&key, sizeof key);
    cleanup(cache.s1);
    cleanup(cache.s2);
    cleanup(cache.t0);
    cleanup(pk);
    return result;
}

static inline int
crypto_verify_challenge(const unsigned char x[CHALLENGE_BYTES],
                        const unsigned char y[CHALLENGE_BYTES]) {
    crypto_uint32 difference = 0;
    for (long long i = 0; i < CHALLENGE_BYTES; ++i) difference |= x[i] ^ y[i];
    return -(int) crypto_uint32_nonzero_01(difference);
}

/* FIPS 204 Algorithm 8. The signature and public key are public inputs. */
static int verify_signed_message(unsigned char *m, long long mlen,
                                 const unsigned char *sm,
                                 const unsigned char *pk) {
    crypto_uint32 roots[N];
    poly z[L], entries[L], challenge, t, w;
    unsigned char hints[K][N];
    unsigned char tr[HASH_BYTES], expected[CHALLENGE_BYTES];
    unsigned char digest[CHALLENGE_BYTES];
    unsigned char input[HASH_BYTES + K * W1_BYTES];
    int result = -1;

    if (hints_unpack(hints, sm + HINT_OFFSET) != 0) return -1;

    /* Decode the signature before writing to the output for in-place opening. */
    ntt_roots(roots);
    for (long long col = 0; col < L; ++col) {
        poly_unpack(&z[col], sm + CHALLENGE_BYTES + col * Z_BYTES, Z_BITS,
                    GAMMA1);
        if (norm_exceeds(&z[col], GAMMA1 - BETA)) return -1;
        ntt(&z[col], roots);
    }
    for (long long i = 0; i < CHALLENGE_BYTES; ++i) expected[i] = sm[i];
    if (sample_challenge(&challenge, expected) != 0) goto done;
    ntt(&challenge, roots);
    hash_public_key(tr, pk);
    for (long long i = 0; i < mlen; ++i)
        m[HASH_BYTES + i] = sm[crypto_sign_mldsa87raw_BYTES + i];
    hash_message(input, tr, m, mlen);

    for (long long row = 0; row < K; ++row) {
        poly_unpack(&t, pk + SEED_BYTES + row * T1_BYTES, 10, 0);
        for (long long i = 0; i < N; ++i) t.coeff[i] <<= D;
        ntt(&t, roots);
        if (sample_matrix_row(entries, pk, row) != 0) goto done;
        matrix_row_product(&w, entries, z);
        for (long long i = 0; i < N; ++i)
            w.coeff[i] =
                sub_mod(w.coeff[i], mul_mod(challenge.coeff[i], t.coeff[i]));
        inverse_ntt(&w, roots);
        for (long long i = 0; i < N; ++i) {
            crypto_uint32 high = high_bits(w.coeff[i]);
            if (hints[row][i]) {
                crypto_uint32 low = low_bits(w.coeff[i], high);
                crypto_uint32 positive =
                    crypto_uint32_nonzero_mask(low) &
                    crypto_uint32_leq_mask(low, (Q - 1) / 2);
                high += (positive & 1u) | (~positive & (HIGH_MODULUS - 1));
                high -=
                    HIGH_MODULUS & crypto_uint32_leq_mask(HIGH_MODULUS, high);
            }
            w.coeff[i] = high;
        }
        poly_pack(input + HASH_BYTES + row * W1_BYTES, &w, W1_BITS, 0);
    }
    crypto_xof_shake256(digest, sizeof digest, input, sizeof input);
    result = crypto_verify_challenge(digest, expected);
    crypto_declassify(&result, sizeof result);
done:
    cleanup(input);
    cleanup(digest);
    cleanup(expected);
    cleanup(tr);
    cleanup(hints);
    cleanup(z);
    cleanup(challenge.coeff);
    cleanup(t.coeff);
    cleanup(w.coeff);
    return result;
}

int crypto_sign_mldsa87raw_open(unsigned char *m, long long *mlen,
                                const unsigned char *sm,
                                long long smlen,
                                const unsigned char *pk) {
    long long i, len;
    *mlen = 0;
    if (smlen < 0) return -1;
    len = smlen - crypto_sign_mldsa87raw_BYTES;
    if (len < 0 || verify_signed_message(m, len, sm, pk) != 0) {
        for (i = 0; i < smlen; ++i) m[i] = 0;
        return -1;
    }

    for (i = 0; i < len; ++i) m[i] = m[HASH_BYTES + i];
    for (i = 0; i < HASH_BYTES; ++i) m[len + i] = 0;
    *mlen = len;
    return 0;
}
