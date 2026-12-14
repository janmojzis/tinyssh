#include "cleanup.h"
#include "fep384.h"
#include "gep384.h"

static const fep384 paramb = {0xd3ec2aef, 0x2a85c8ed, 0x8a2ed19d, 0xc656398d,
                              0x5013875a, 0x0314088f, 0xfe814112, 0x181d9c6e,
                              0xe3f82d19, 0x988e056b, 0xe23ee7e4, 0xb3312fa7};

/* Use Z = 0 for infinity. */
static void neutral(gep384 p) {
    fep384_0(p[0]);
    fep384_0(p[1]);
    fep384_0(p[2]);
}

/*
p = q
*/
static void copy(gep384 p, gep384 q) {

    fep384_copy(p[0], q[0]);
    fep384_copy(p[1], q[1]);
    fep384_copy(p[2], q[2]);
}

/*
if (b) p = q;
*/
static void cmov(gep384 p, gep384 q, crypto_uint32 b) {

    fep384_cmov(p[0], q[0], b);
    fep384_cmov(p[1], q[1], b);
    fep384_cmov(p[2], q[2], b);
}

/*
if (p == oo) return 1;
else return 0
*/
static int isneutral(gep384 p) { return 1 + fep384_isnonzero(p[2]); }

static void dbl(gep384 p, gep384 q) {

    gep384 o;
    fep384 t0, t1, t2, S, S2, M, ZZ, U;

    fep384_mul2(t0, q[1]);  /* t0 = 2 * Y1                  */
    fep384_mul2(t1, t0);    /* t1 = 4 * Y1                  */
    fep384_sq(t2, t0);      /* t2 = 4 * Y1^2                */
    fep384_mul2(t2, t2);    /* t2 = 8 * Y1^2                */
    fep384_sq(U, t2);       /* U = 64 * Y1^4                */

    fep384_mul(S, t2, q[0]);
    fep384_mul2(S, S);  /* S  = 16 * X * Y^2            */
    fep384_mul2(S2, S); /* S2 = 32 * X * Y^2            */

    fep384_mul(o[2], t1, q[2]); /* Z3 = 4 * Y1 * Z1             */

    fep384_sq(ZZ, q[2]);
    fep384_add(t1, q[0], ZZ);
    fep384_sub(t2, q[0], ZZ);
    fep384_mul(M, t1, t2);
    fep384_mul6(M, M); /* M  = 6 * (X1^2 - Z1^4)       */
    fep384_sq(o[0], M);
    fep384_sub(o[0], o[0], S2); /* X3 = M^2 - 2S                */
    fep384_sub(o[1], S, o[0]);
    fep384_mul(o[1], o[1], M);
    fep384_sub(o[1], o[1], U); /* Y3 = M * (S - X3) - 64 * Y1^4 */

    copy(p, o);

    cleanup(o);
    cleanup(t0);
    cleanup(t1);
    cleanup(t2);
    cleanup(S);
    cleanup(S2);
    cleanup(M);
    cleanup(ZZ);
    cleanup(U);
}

/* Window additions can omit the equal-point case. */
static void add(gep384 out, gep384 p, gep384 q, int complete) {

    fep384 ZZ1, ZZ2, S1, S2, R, RR, U1, U2, H, HH, HHH, t0, t1;
    gep384 o;

    fep384_sq(ZZ1, p[2]);
    fep384_sq(ZZ2, q[2]);
    fep384_mul(S1, ZZ2, q[2]);
    fep384_mul(S2, ZZ1, p[2]);
    fep384_mul(S1, S1, p[1]);  /* S1 = Y1 * Z2^3   */
    fep384_mul(S2, S2, q[1]);  /* S2 = Y2 * Z1^3   */
    fep384_sub(R, S1, S2);     /* R  = S1 - S2     */
    fep384_mul(U1, p[0], ZZ2); /* U1 = X1 * Z2^2   */
    fep384_mul(U2, q[0], ZZ1); /* U2 = X2 * Z1^2   */
    fep384_sub(H, U1, U2);     /* H  = U1 - U2     */

    fep384_mul(o[2], H, p[2]);
    fep384_mul(o[2], o[2], q[2]); /* Z3 = H * Z1 * Z2 */

    fep384_sq(RR, R);       /* R^2 */
    fep384_sq(HH, H);       /* H^2 */
    fep384_mul(HHH, HH, H); /* H^3 */
    fep384_mul(t0, U1, HH); /*     U1 * H^2 */
    fep384_mul2(t1, t0);    /* 2 * U1 * H^2 */
    fep384_sub(o[0], RR, t1);
    fep384_add(o[0], o[0], HHH); /* X3 = R^2 + H^3 - 2 * U1 * H^2 */

    fep384_sub(o[1], t0, o[0]);
    fep384_mul(o[1], R, o[1]);
    fep384_mul(t1, S1, HHH);
    fep384_sub(o[1], o[1], t1); /* Y3 = R * (U1 * H^2 - X3) - S1 * H^3 */

    if (complete) {
        gep384 doubled;
        dbl(doubled, p);
        cmov(o, doubled, (1 + fep384_isnonzero(H)) & (1 + fep384_isnonzero(R)));
        cleanup(doubled);
    }
    /* if (p = neutral) o = q */
    /* if (q = neutral) o = p */
    cmov(o, q, isneutral(p));
    cmov(o, p, isneutral(q));
    copy(out, o);

    cleanup(o);
    cleanup(ZZ1);
    cleanup(ZZ2);
    cleanup(S1);
    cleanup(S2);
    cleanup(R);
    cleanup(RR);
    cleanup(U1);
    cleanup(U2);
    cleanup(H);
    cleanup(HH);
    cleanup(HHH);
    cleanup(t0);
    cleanup(t1);
}

void gep384_add(gep384 out, gep384 p, gep384 q) { add(out, p, q, 1); }

/*
checks if point is on curve x^3 - 3x + b = y^2
*/
static int checkaffine(const fep384 x, const fep384 y) {

    fep384 tmpx, tmpy;
    int ret;

    fep384_sq(tmpx, x);
    fep384_mul(tmpx, tmpx, x);      /*           x ^ 3          */
    fep384_mul3(tmpy, x);           /*                   3x     */
    fep384_sub(tmpy, paramb, tmpy); /*                  -3x + b */
    fep384_add(tmpx, tmpx, tmpy);   /*           x ^ 3 - 3x + b */

    fep384_sq(tmpy, y); /*  y ^ 2                   */

    fep384_sub(tmpx, tmpx, tmpy); /*  y ^ 2  = x ^ 3 - 3x + b */
    ret = fep384_isnonzero(tmpx);

    cleanup(tmpx);
    cleanup(tmpy);
    return ret;
}

int gep384_tobytes(unsigned char *out, gep384 in) {
    fep384 invz, invz2, x, y;
    int ret;

    /* Inversion maps zero to zero. The resulting (0,0) fails checkaffine. */

    fep384_inv(invz, in[2]);
    fep384_sq(invz2, invz);
    fep384_mul(x, in[0], invz2);
    fep384_mul(invz, invz, invz2);
    fep384_mul(y, in[1], invz);

    fep384_tobytes(out, x);
    fep384_tobytes(out + 48, y);
    ret = checkaffine(x, y);

    cleanup(invz);
    cleanup(invz2);
    cleanup(x);
    cleanup(y);
    return ret;
}

int gep384_frombytes(gep384 out, const unsigned char *in) {

    fep384_frombytes(out[0], in);
    fep384_frombytes(out[1], in + 48);
    fep384_1(out[2]);

    return checkaffine(out[0], out[1]);
}

/*
point multiplication using windowed method
*/
void gep384_scalarmult(gep384 o, gep384 q, const crypto_uint32 scalar[12]) {

    long long i, j;
    gep384 t[16], sp, p;
    unsigned char e[96];

    for (i = 0; i < 96; ++i) e[i] = (scalar[i / 8] >> (4 * (i % 8))) & 0x0f;

    neutral(p);
    neutral(sp);

    /* precompute points */
    copy(t[0], p);
    copy(t[1], q);
    for (i = 2; i < 16; ++i) {
        if ((i & 1) == 0)
            dbl(t[i], t[i / 2]);
        else
            add(t[i], t[i - 1], q, 0);
    }

    /* Each window adds a prefix times 16 and a digit at most 15.
       Since the scalar is reduced, the nonzero coefficients are below
       the group order and have disjoint ranges. */
    for (i = 95; i >= 0; --i) {
        for (j = 0; j < 4; ++j) dbl(p, p);
        for (j = 0; j < 16; ++j)
            cmov(sp, t[j], crypto_uint32_equal_01(e[i], j));
        add(p, p, sp, 0);
    }
    copy(o, p);

    cleanup(e);
    cleanup(t);
    cleanup(sp);
    cleanup(p);
}

void gep384_scalarmult_base(gep384 out, const crypto_uint32 scalar[12]) {

    /* Standard P-384 generator in Jacobian coordinates. */
    gep384 generator = {{0x72760ab7, 0x3a545e38, 0xbf55296c, 0x5502f25d,
                         0x82542a38, 0x59f741e0, 0x8ba79b98, 0x6e1d3b62,
                         0xf320ad74, 0x8eb1c71e, 0xbe8b0537, 0xaa87ca22},
                        {0x90ea0e5f, 0x7a431d7c, 0x1d7e819d, 0x0a60b1ce,
                         0xb5f0b8c0, 0xe9da3113, 0x289a147c, 0xf8f41dbd,
                         0x9292dc29, 0x5d9e98bf, 0x96262c6f, 0x3617de4a},
                        {1}};

    gep384_scalarmult(out, generator, scalar);
}
