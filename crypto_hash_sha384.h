#ifndef crypto_hash_sha384_H
#define crypto_hash_sha384_H

#define crypto_hash_sha384_tinyssh_BYTES 48
extern void crypto_hash_sha384_tinyssh(unsigned char *, const unsigned char *,
                                       long long);

#define crypto_hash_sha384 crypto_hash_sha384_tinyssh
#define crypto_hash_sha384_BYTES crypto_hash_sha384_tinyssh_BYTES
#define crypto_hash_sha384_IMPLEMENTATION "tinyssh"
#define crypto_hash_sha384_VERSION "-"

#endif
