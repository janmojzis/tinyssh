#ifndef SUBPROCESS_H____
#define SUBPROCESS_H____

#include "account.h"

extern int subprocess_sign(unsigned char *, long long, const char *,
                           unsigned char *, long long);
extern int subprocess_auth(const struct account *, const char *,
                           const char *);

#endif
