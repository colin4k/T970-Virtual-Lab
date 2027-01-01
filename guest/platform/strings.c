// Minimal freestanding string support for the QEMU-only fixture.
#include <stddef.h>
int strcmp(const char *a, const char *b) {
    while (*a && *a == *b) { ++a; ++b; }
    return (unsigned char)*a - (unsigned char)*b;
}
int memcmp(const void *a, const void *b, size_t n) {
    const unsigned char *x = a, *y = b;
    for (size_t i = 0; i < n; ++i)
        if (x[i] != y[i]) return x[i] - y[i];
    return 0;
}
size_t strlcpy(char *dst, const char *src, size_t cap) {
    size_t n = 0;
    while (src[n]) {
        if (n + 1 < cap) dst[n] = src[n];
        ++n;
    }
    if (cap) dst[n < cap ? n : cap - 1] = 0;
    return n;
}
#ifdef LAB_WFE
#include "flsll.inc"
#else
typedef unsigned ml_page_protection_t;
#include "page_type.inc"
#endif
