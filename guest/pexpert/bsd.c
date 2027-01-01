// Linked with the objects produced by XNU's own BSD makefiles.
extern char *strsep(char **, const char *);
extern void *memchr(const void *, int, size_t);
#include "lab.c"

void kernel_test(boot_args *args) {
    char buf[BOOT_LINE_LENGTH];
    if (!args || !memchr(args->CommandLine, 0, sizeof(buf)))
        panic("missing terminator");
    memcpy(buf, args->CommandLine, sizeof(buf));
    char *remain = buf;
    char *name = strsep(&remain, "=");
    if (!name || strcmp(name, "t970lab") || !remain)
        panic("BSD parser");
    if (!strcmp(remain, "970"))
        say("BSD: memchr + strsep value=970\n");
    else if (!strcmp(remain, "971"))
        say("BSD: memchr + strsep value=971\n");
    else
        panic("BSD value");
    // The XNU pexpert parser independently reads the original buffer.
    lab_main(args);
}
