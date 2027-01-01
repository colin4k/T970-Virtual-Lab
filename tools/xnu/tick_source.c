// A lab-only clock provider with one exported function and a startup failure control.
#include <mach/kmod.h>
#include <mach/mach_time.h>

_Static_assert(sizeof(kmod_info_t) == 196, "unexpected kmod ABI");

kern_return_t probe_start(kmod_info_t *info, void *data)
{
    (void)data;
    if (!info || info->info_version != KMOD_INFO_VERSION) return 4;
    if (!mach_absolute_time()) return 4;
    return LAB_START_RESULT;
}

kern_return_t probe_stop(kmod_info_t *info, void *data)
{
    (void)info;
    (void)data;
    return 0;
}

unsigned t970_adjust(unsigned tick)
{
    return tick + 23;
}

KMOD_EXPLICIT_DECL(org.t970lab.TickSource, "1.0.0", probe_start, probe_stop)
