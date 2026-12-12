#ifndef crypto_verify_48_H
#define crypto_verify_48_H

#define crypto_verify_48_tinyssh_BYTES 48
extern int crypto_verify_48_tinyssh(const unsigned char *,
                                    const unsigned char *);

#define crypto_verify_48 crypto_verify_48_tinyssh
#define crypto_verify_48_BYTES crypto_verify_48_tinyssh_BYTES
#define crypto_verify_48_IMPLEMENTATION "tinyssh"
#define crypto_verify_48_VERSION "-"

#endif
