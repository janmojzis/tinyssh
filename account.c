/*
20261215

The 'account' library keeps the account found at authorization,
so the session runs under the same account.
*/

#include <pwd.h>
#include "byte.h"
#include "str.h"
#include "e.h"
#include "account.h"

/*
The 'account_get' function looks up the account 'name' and copies
the name, UID, GID, home directory and shell into 'a'.
Function returns 0 if the account doesn't exist or doesn't fit into 'a'.
*/
int account_get(struct account *a, const char *name) {

    struct passwd *pw;
    const char *shell;

    byte_zero(a, sizeof *a);
    pw = getpwnam(name);
    if (!pw) return 0;

    shell = pw->pw_shell;
    if (!shell || !shell[0]) shell = "/bin/sh";

    if (!pw->pw_name || !pw->pw_dir) goto toolong;
    if (!str_copyn(a->name, sizeof a->name, pw->pw_name)) goto toolong;
    if (!str_copyn(a->dir, sizeof a->dir, pw->pw_dir)) goto toolong;
    if (!str_copyn(a->shell, sizeof a->shell, shell)) goto toolong;
    a->uid = pw->pw_uid;
    a->gid = pw->pw_gid;
    return 1;

toolong:
    byte_zero(a, sizeof *a);
    errno = ENAMETOOLONG;
    return 0;
}

/*
The 'account_check' function returns 1 if the name of the account
still belongs to the same UID.
*/
int account_check(const struct account *a) {

    struct passwd *pw;

    if (!a->name[0]) return 0;
    pw = getpwnam(a->name);
    if (!pw) return 0;
    return pw->pw_uid == a->uid;
}
