#ifndef LIMIT_H____
#define LIMIT_H____

#include "haslimits.h"
#ifdef HASLIMITS
#include <limits.h>
#endif

#ifndef LOGIN_NAME_MAX
#define LOGIN_NAME_MAX 256
#endif

#ifndef NAME_MAX
#define NAME_MAX 255
#endif

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#ifndef TTY_NAME_MAX
#define TTY_NAME_MAX 32
#endif

#endif
