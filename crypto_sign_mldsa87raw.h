#ifndef crypto_sign_mldsa87raw_H
#define crypto_sign_mldsa87raw_H

#define crypto_sign_mldsa87raw_PUBLICKEYBYTES 2592
#define crypto_sign_mldsa87raw_SECRETKEYBYTES 32
#define crypto_sign_mldsa87raw_BYTES 4627

extern int crypto_sign_mldsa87raw_keypair(unsigned char *pk, unsigned char *sk);
extern int crypto_sign_mldsa87raw(unsigned char *sm, long long *smlen,
                                  const unsigned char *m, long long mlen,
                                  const unsigned char *sk);
extern int crypto_sign_mldsa87raw_open(unsigned char *m, long long *mlen,
                                       const unsigned char *sm, long long smlen,
                                       const unsigned char *pk);

#endif
