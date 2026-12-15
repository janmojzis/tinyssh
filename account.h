#ifndef ACCOUNT_H____
#define ACCOUNT_H____

#include <sys/types.h>
#include "limit.h"

struct account {
    char name[LOGIN_NAME_MAX + 1];
    uid_t uid;
    gid_t gid;
    char dir[PATH_MAX];
    char shell[PATH_MAX];
};

extern int account_get(struct account *, const char *);
extern int account_check(const struct account *);

#endif
