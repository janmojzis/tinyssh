#ifndef nistp384_H
#define nistp384_H

#define nistp384_PUBLICKEYBYTES 96
#define nistp384_SECRETKEYBYTES 48

extern int nistp384_keypair(unsigned char *, unsigned char *);

#define nistp384_dh_BYTES 48
#define nistp384_dh_PUBLICKEYBYTES nistp384_PUBLICKEYBYTES
#define nistp384_dh_SECRETKEYBYTES nistp384_SECRETKEYBYTES

extern int nistp384_dh(unsigned char *, const unsigned char *,
                       const unsigned char *);

#define nistp384_sign_BYTES 96
#define nistp384_sign_PUBLICKEYBYTES nistp384_PUBLICKEYBYTES
#define nistp384_sign_SECRETKEYBYTES nistp384_SECRETKEYBYTES

extern int nistp384_sign(unsigned char *, long long *, const unsigned char *,
                         long long, const unsigned char *);
extern int nistp384_sign_open(unsigned char *, long long *,
                              const unsigned char *, long long,
                              const unsigned char *);

#endif
