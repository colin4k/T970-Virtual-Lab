// No device, service or I/O. Built only for the T970 QEMU collection.
#include <mach/kmod.h>
#include <mach/mach_time.h>

_Static_assert(sizeof(kmod_info_t) == 196, "unexpected kmod ABI");
_Static_assert(__builtin_offsetof(kmod_info_t, start) == 180, "unexpected start offset");

#ifdef LAB_CONSUMER
extern unsigned t970_adjust(unsigned);
#endif

kern_return_t probe_start(kmod_info_t *info, void *data)
{
    (void)data;
    if (!info || info->info_version != KMOD_INFO_VERSION) return 4;
#ifdef LAB_CONSUMER
#ifdef LAB_READY_ON
    // Only this experiment mutates the counter. Requests are synchronous.
    static volatile unsigned countdown = LAB_READY_ON;
    if (t970_adjust(970) != 993) return 4;
    unsigned left = countdown;
    if (left <= 1) return 0;
    countdown = left - 1;
    return 5;
#else
    return t970_adjust(970) == 993 ? 0 : 5;
#endif
#else
    return mach_absolute_time() != 0 ? 0 : 5;
#endif
}

kern_return_t probe_stop(kmod_info_t *info, void *data)
{
    (void)info;
    (void)data;
    return 0;
}

KMOD_EXPLICIT_DECL(org.t970lab.StartProbe, "1.0.0", probe_start, probe_stop)
