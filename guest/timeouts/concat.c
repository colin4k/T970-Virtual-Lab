// Freestanding guest support. Count the complete result even on truncation.
#include <stddef.h>

size_t strlcat(char *dst, const char *src, size_t cap)
{
    size_t used = 0, n = 0;
    while (used < cap && dst[used]) {
        ++used;
    }
    while (src[n]) {
        if (n + 1 < cap - used) {
            dst[used + n] = src[n];
        }
        ++n;
    }
    if (used < cap) {
        dst[n < cap - used ? used + n : cap - 1] = 0;
    }
    return used + n;
}
