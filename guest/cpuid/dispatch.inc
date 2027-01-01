
#include <kern/processor.h>
#include <arm/cpu_data_internal.h>

// Only the boot pset path is in scope. Publish the one callback needed by
// processor_state_update_idle using the target compiler and the XNU ABI.
struct sched_dispatch_table lab_dispatch __asm__("_sched_clutch_dispatch");
void lab_register_dispatch(void);
void lab_register_dispatch(void)
{
    lab_dispatch.update_pset_load_average = sched_update_pset_load_average;
}

_Static_assert(__builtin_offsetof(cpu_data_t, cpu_running) == 0x69, "cpu_running");
_Static_assert(__builtin_offsetof(struct processor, processor_set) == 0x20, "processor_set");
_Static_assert(__builtin_offsetof(struct processor, processor_online) == 0x66b, "processor_online");
