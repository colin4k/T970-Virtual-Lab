// No active tracing or preemption diagnostics in the boot fixture.
.globl _kdebug_enable, _sched_preemption_disable_debug_mode
.zerofill __DATA,__bss,_kdebug_enable,8,3
.zerofill __DATA,__bss,_sched_preemption_disable_debug_mode,8,3
.globl _lab_daif
.zerofill __DATA,__bss,_lab_daif,8,3

// Both locks are expected to be held. Never return to the guest scheduler.
.globl _sched_processor_change_mode_locked
_sched_processor_change_mode_locked:
    mrs x9, DAIF
    adrp x10, _lab_daif@PAGE
    str x9, [x10, _lab_daif@PAGEOFF]
