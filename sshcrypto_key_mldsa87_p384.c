#include <limits.h>
#include <stdint.h>

#include "byte.h"
#include "cleanup.h"
#include "crypto_declassify.h"
#include "packetparser.h"
#include "sshcrypto.h"

static const char name[] = sshcrypto_MLDSA87_P384_NAME;
#define COMPOSITE_LABEL "COMPSIG-MLDSA87-ECDSA-P384-SHA512"

static const unsigned char label[] = COMPOSITE_LABEL;
/* The terminating zero encodes the empty SSH composite context. */
static const unsigned char prefix[] =
    "CompositeAlgorithmSignatures2025" COMPOSITE_LABEL;

#define MLDSA_BYTES crypto_sign_mldsa87raw_BYTES
#define P384_BYTES crypto_sign_nistp384_BYTES
#define SIGNATURE_BYTES sshcrypto_MLDSA87_P384_BYTES

#define SCALAR_BYTES (P384_BYTES / 2)
#define SCALARS_MAX (2 * (4 + 1 + SCALAR_BYTES))
#define POINT_BYTES (1 + crypto_sign_nistp384_PUBLICKEYBYTES)
#define PUBLICKEY_BLOB_BYTES                                                   \
    (crypto_sign_mldsa87raw_PUBLICKEYBYTES + 4 + POINT_BYTES)
#define BLOB_HEADER_BYTES ((int) (8 + sizeof name - 1))

#define REPRESENTATIVE_BYTES ((int) (sizeof prefix + crypto_hash_sha512_BYTES))
#define MLDSA_PREFIX_BYTES ((int) (2 + sizeof label - 1))
#define MLDSA_MESSAGE_BYTES (MLDSA_PREFIX_BYTES + REPRESENTATIVE_BYTES)

static void encode_mldsa_message(unsigned char out[MLDSA_MESSAGE_BYTES],
                                 const unsigned char *m, long long mlen) {
    /* Pure ML-DSA supplies Label as its FIPS 204 context. */
    out[0] = 0;
    out[1] = sizeof label - 1;
    byte_copy(out + 2, sizeof label - 1, label);
    unsigned char *representative = out + MLDSA_PREFIX_BYTES;
    byte_copy(representative, sizeof prefix, prefix);
    crypto_hash_sha512(representative + sizeof prefix, m ? m : prefix, mlen);
}

int mldsa87_p384_keypair(unsigned char *pk, unsigned char *sk) {
    if (crypto_sign_mldsa87raw_keypair(pk, sk) != 0 ||
        crypto_sign_nistp384_keypair(
            pk + crypto_sign_mldsa87raw_PUBLICKEYBYTES,
            sk + crypto_sign_mldsa87raw_SECRETKEYBYTES) != 0) {
        cleanup_(pk, sshcrypto_MLDSA87_P384_PUBLICKEYBYTES);
        cleanup_(sk, sshcrypto_MLDSA87_P384_SECRETKEYBYTES);
        return -1;
    }
    crypto_declassify(pk, sshcrypto_MLDSA87_P384_PUBLICKEYBYTES);
    return 0;
}

int mldsa87_p384_sign(unsigned char *sm, long long *smlen,
                      const unsigned char *m, long long mlen,
                      const unsigned char *sk) {
    unsigned char mldsa_message[MLDSA_MESSAGE_BYTES];
    unsigned char signed_rep[SIGNATURE_BYTES + MLDSA_MESSAGE_BYTES];
    long long signed_replen;
    int result = -1;

    *smlen = 0;
    if (mlen < 0 || mlen > LLONG_MAX - SIGNATURE_BYTES ||
        (unsigned long long) mlen > SIZE_MAX - SIGNATURE_BYTES || (mlen && !m))
        return -1;
    encode_mldsa_message(mldsa_message, m, mlen);
    if (crypto_sign_mldsa87raw(signed_rep, &signed_replen, mldsa_message,
                               sizeof mldsa_message, sk) != 0)
        goto done;
    if (crypto_sign_nistp384(signed_rep + MLDSA_BYTES, &signed_replen,
                             mldsa_message + MLDSA_PREFIX_BYTES,
                             REPRESENTATIVE_BYTES,
                             sk + crypto_sign_mldsa87raw_SECRETKEYBYTES) != 0)
        goto done;

    if (mlen) byte_copyr(sm + SIGNATURE_BYTES, mlen, m);
    byte_copy(sm, SIGNATURE_BYTES, signed_rep);
    crypto_declassify(sm, SIGNATURE_BYTES);
    *smlen = mlen + SIGNATURE_BYTES;
    result = 0;
done:
    cleanup(signed_rep);
    cleanup(mldsa_message);
    return result;
}

int mldsa87_p384_open(unsigned char *m, long long *mlen,
                      const unsigned char *sm, long long smlen,
                      const unsigned char *pk) {
    unsigned char mldsa_message[MLDSA_MESSAGE_BYTES];
    unsigned char signed_rep[MLDSA_BYTES + MLDSA_MESSAGE_BYTES];
    unsigned char opened[sizeof signed_rep];
    long long opened_len;
    int result = -1;

    *mlen = 0;
    if (smlen < SIGNATURE_BYTES || (unsigned long long) smlen > SIZE_MAX)
        return -1;
    long long len = smlen - SIGNATURE_BYTES;
    const unsigned char *message = sm + SIGNATURE_BYTES;
    encode_mldsa_message(mldsa_message, message, len);

    byte_copy(signed_rep, P384_BYTES, sm + MLDSA_BYTES);
    byte_copy(signed_rep + P384_BYTES, REPRESENTATIVE_BYTES,
              mldsa_message + MLDSA_PREFIX_BYTES);
    if (crypto_sign_nistp384_open(
            opened, &opened_len, signed_rep, P384_BYTES + REPRESENTATIVE_BYTES,
            pk + crypto_sign_mldsa87raw_PUBLICKEYBYTES) != 0)
        goto done;

    byte_copy(signed_rep, MLDSA_BYTES, sm);
    byte_copy(signed_rep + MLDSA_BYTES, sizeof mldsa_message, mldsa_message);
    if (crypto_sign_mldsa87raw_open(opened, &opened_len, signed_rep,
                                    sizeof signed_rep, pk) != 0)
        goto done;

    if (len) byte_copy(m, len, message);
    *mlen = len;
    result = 0;
done:
    cleanup(opened);
    cleanup(signed_rep);
    cleanup(mldsa_message);
    return result;
}

static void put_blob_header(struct buf *b, crypto_uint32 inner_len) {
    buf_putnum32(b, BLOB_HEADER_BYTES + inner_len);
    buf_putstring(b, name);
    buf_putnum32(b, inner_len);
}

/* Check field sizes before parsing so malformed blobs return 0. */
static long long parse_blob_header(const unsigned char *x, long long xlen) {
    long long pos = 0;
    crypto_uint32 len;

    if (xlen < BLOB_HEADER_BYTES) return 0;
    pos = packetparser_uint32(x, xlen, pos, &len);
    if (len != sizeof name - 1) return 0;
    pos = packetparser_skip(x, xlen, pos, len);
    if (!byte_isequal(x + pos - len, len, (const unsigned char *) name))
        return 0;
    pos = packetparser_uint32(x, xlen, pos, &len);
    if (len != xlen - pos) return 0;
    return pos;
}

static long long parse_mpint(const unsigned char *x, long long xlen,
                             long long pos, unsigned char *out) {
    crypto_uint32 len;
    crypto_uint8 first;

    if (xlen - pos < 4) return 0;
    pos = packetparser_uint32(x, xlen, pos, &len);
    if (!len || len > SCALAR_BYTES + 1 || len > xlen - pos) return 0;

    /* Only a required sign byte may precede the positive scalar. */
    long long next = packetparser_uint8(x, xlen, pos, &first);
    if (first & 0x80) return 0;
    if (!first) {
        if (len == 1) return 0;
        pos = next;
        --len;
        packetparser_uint8(x, xlen, pos, &first);
        if (!(first & 0x80)) return 0;
    }
    if (len > SCALAR_BYTES) return 0;
    byte_zero(out, SCALAR_BYTES - len);
    return packetparser_copy(x, xlen, pos, out + (SCALAR_BYTES - len), len);
}

void mldsa87_p384_putsignature(struct buf *b, const unsigned char *x) {
    unsigned char storage[SCALARS_MAX + 1];
    struct buf scalars = {storage, 0, sizeof storage};

    buf_putmpint(&scalars, x + MLDSA_BYTES, SCALAR_BYTES);
    buf_putmpint(&scalars, x + MLDSA_BYTES + SCALAR_BYTES, SCALAR_BYTES);
    put_blob_header(b, MLDSA_BYTES + (crypto_uint32) scalars.len);
    buf_put(b, x, MLDSA_BYTES);
    buf_put(b, scalars.buf, scalars.len);
}

void mldsa87_p384_putsignpk(struct buf *b, const unsigned char *x) {
    put_blob_header(b, PUBLICKEY_BLOB_BYTES);
    buf_put(b, x, crypto_sign_mldsa87raw_PUBLICKEYBYTES);
    buf_putnum32(b, POINT_BYTES);
    buf_putnum8(b, 4);
    buf_put(b, x + crypto_sign_mldsa87raw_PUBLICKEYBYTES,
            crypto_sign_nistp384_PUBLICKEYBYTES);
}

void mldsa87_p384_putsignpkbase64(struct buf *b, const unsigned char *x) {
    unsigned char storage[4 + BLOB_HEADER_BYTES + PUBLICKEY_BLOB_BYTES + 1];
    struct buf key = {storage, 0, sizeof storage};

    mldsa87_p384_putsignpk(&key, x);
    buf_putbase64(b, key.buf + 4, key.len - 4);
}

int mldsa87_p384_parsesignature(unsigned char *out, const unsigned char *x,
                                long long xlen) {
    if (xlen > BLOB_HEADER_BYTES + MLDSA_BYTES + SCALARS_MAX) return 0;
    long long pos = parse_blob_header(x, xlen);
    if (!pos || xlen - pos < MLDSA_BYTES) return 0;
    pos = packetparser_copy(x, xlen, pos, out, MLDSA_BYTES);
    pos = parse_mpint(x, xlen, pos, out + MLDSA_BYTES);
    if (!pos) return 0;
    pos = parse_mpint(x, xlen, pos, out + MLDSA_BYTES + SCALAR_BYTES);
    if (!pos || pos != xlen) return 0;
    packetparser_end(x, xlen, pos);
    return 1;
}

int mldsa87_p384_parsesignpk(unsigned char *out, const unsigned char *x,
                             long long xlen) {
    crypto_uint32 len;
    crypto_uint8 tag;

    if (xlen != BLOB_HEADER_BYTES + PUBLICKEY_BLOB_BYTES) return 0;
    long long pos = parse_blob_header(x, xlen);
    if (!pos) return 0;
    pos = packetparser_copy(x, xlen, pos, out,
                            crypto_sign_mldsa87raw_PUBLICKEYBYTES);
    pos = packetparser_uint32(x, xlen, pos, &len);
    if (len != POINT_BYTES) return 0;
    pos = packetparser_uint8(x, xlen, pos, &tag);
    if (tag != 4) return 0;
    pos = packetparser_copy(x, xlen, pos,
                            out + crypto_sign_mldsa87raw_PUBLICKEYBYTES,
                            crypto_sign_nistp384_PUBLICKEYBYTES);
    packetparser_end(x, xlen, pos);
    return 1;
}
