#ifndef crypto_verify_96_H
#define crypto_verify_96_H

#define crypto_verify_96_tinyssh_BYTES 96
extern int crypto_verify_96_tinyssh(const unsigned char *,
                                    const unsigned char *);

#define crypto_verify_96 crypto_verify_96_tinyssh
#define crypto_verify_96_BYTES crypto_verify_96_tinyssh_BYTES
#define crypto_verify_96_IMPLEMENTATION "tinyssh"
#define crypto_verify_96_VERSION "-"

#endif
