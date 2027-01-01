// Linked with the objects produced by XNU's own BSD makefiles.
extern char *strsep(char **, const char *);
extern void *memchr(const void *, int, size_t);
#include "lab.c"

#ifdef LAB_KERNEL_OBJECTS
// Supply the standalone runtime for XNU's stack protector. The timer is
// simulation input only. This harness cannot provide production entropy.
uintptr_t __stack_chk_guard;
_Noreturn void __stack_chk_fail(void) { panic("stack check"); }
#endif

#ifdef LAB_OSFMK
#include "osfmk.c"
#endif

void kernel_test(boot_args *args) {
#ifdef LAB_KERNEL_OBJECTS
    uintptr_t ticks;
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(ticks));
    __stack_chk_guard = ticks | 1;
    say("XNU-OBJECTS: BSD + pexpert\n");
#endif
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
#if defined(LAB_OSFMK) && !defined(LAB_TOPOLOGY)
    check_memory(args);
#endif
    // The XNU pexpert parser independently reads the original buffer.
    lab_main(args);
}
