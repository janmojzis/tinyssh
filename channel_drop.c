/*
20140129
Jan Mojzis
Public domain.
*/

#include <sys/stat.h>
#include <unistd.h>
#include "dropuidgid.h"
#include "newenv.h"
#include "logsys.h"
#include "channel.h"

int channel_droppriv(const struct account *a, char **shell) {

    char *name;

    /* the name from authorization must still belong to the same UID */
    if (!account_check(a)) return 0;

    if (isatty(0)) {
        name = ttyname(0);
        if (!name) return 0;
        if (!newenv_env("SSH_TTY", name)) return 0;
        /* setowner: remove group/other bits before the tty belongs to the user's group */
        if (fchmod(0, 0600) == -1) return 0;
        if (fchown(0, a->uid, a->gid) == -1) return 0;
    }

    logsys_login(a->name, channel.remoteip, 0, 0);

    /* drop privileges */
    if (!dropuidgid(a->name, a->uid, a->gid)) return 0;

    if (chdir(a->dir) == -1) return 0;
    if (!newenv_env("HOME", a->dir)) return 0;
    if (!newenv_env("USER", a->name)) return 0;
    if (!newenv_env("LOGNAME", a->name)) return 0;
    if (!newenv_env("LOGIN", a->name)) return 0;
    if (!newenv_env("SHELL", a->shell)) return 0;

    *shell = (char *) a->shell;
    return 1;
}
