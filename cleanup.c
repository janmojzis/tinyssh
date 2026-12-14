#include <string.h>
#include "cleanup.h"

void cleanup_(void *yv, long long ylen) {
    if (ylen <= 0) return;
#ifdef __GNUC__
    memset(yv, 0, (size_t) ylen);
    /* the barrier makes the compiler assume the zeroed memory is read */
    __asm__ __volatile__("" : : "r"(yv) : "memory");
#else
    {
        volatile unsigned char *y = (volatile unsigned char *) yv;
        while (ylen-- > 0) *y++ = 0;
    }
#endif
}
