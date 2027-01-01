// Isolated QEMU fixture only. XNU supplies arm_init and cpu_data_init.
// No scheduler or complete VM subsystem.
.text
.p2align 11
.globl _ExceptionVectorsBase
_ExceptionVectorsBase:
.rept 16
    b _lab_fault
    .space 124
.endr
_lab_fault:
    mrs x4, ESR_EL1
    mrs x5, FAR_EL1
    mrs x6, ELR_EL1
    b _lab_failed
.globl _lab_failed
_lab_failed:
    b _lab_park

#ifdef LAB_PLATFORM
#ifdef LAB_WFE
#ifdef LAB_BOOTCPU
#ifdef LAB_CLOCK
// XNU has returned from rtclock_early_init. Preserve the caller stack.
.globl _kernel_debug_string_early
_kernel_debug_string_early:
#ifdef LAB_STARTUP
    adrp x9, _lab_registered@PAGE
    ldr w10, [x9, _lab_registered@PAGEOFF]
    cbnz w10, 1f
    mov w10, #1
    str w10, [x9, _lab_registered@PAGEOFF]
#ifdef LAB_CPUID
    stp x29, x30, [sp, #-16]!
    bl _lab_register_dispatch
    ldp x29, x30, [sp], #16
#endif
    b _lab_register
1:  ret
.zerofill __DATA,__bss,_lab_registered,4,2
#ifdef LAB_TIMERS
// Timer diagnostics only. Both print calls are watched, no console output.
.globl _printf
_printf:
    mov w0, #0
    ret
.globl _kprintf
_kprintf:
    ret
#ifdef LAB_CPUID
#include "../cpuid/boundary.inc"
#else
// Stop after the initial boot CPU timer queue, before CPUID probing.
.globl _do_cpuid
_do_cpuid:
#endif
#elif defined(LAB_LOCKS)
.globl _timer_call_init
_timer_call_init:
#elif defined(LAB_TIMEOUTS)
.globl _lab_lock_boundary
_lab_lock_boundary:
#else
.globl _machine_timeout_init
_machine_timeout_init:
#endif
#endif
    bl _lab_measure
#else
// Boundary after machine_set_current_thread and cpu_bootstrap.
.globl _rtclock_early_init
_rtclock_early_init:
#endif
    mrs x18, TPIDR_EL1
#else
// Observe after the original XNU event configuration and /chosen lookups.
// Only the disposable guest makes this second, EVNTEN-off measurement.
.globl _check_for_failure_injection
_check_for_failure_injection:
#endif
    isb
    mrs x9, CNTKCTL_EL1
    mrs x10, CNTFRQ_EL0
    mrs x11, CNTVCT_EL0
    wfe
    wfe
    isb
    mrs x12, CNTVCT_EL0
    bic x13, x9, #4
    msr CNTKCTL_EL1, x13
    isb
    mrs x14, CNTKCTL_EL1
    mrs x16, CNTVCT_EL0
    wfe
    wfe
    isb
    mrs x15, CNTVCT_EL0
    msr CNTKCTL_EL1, x9
    isb
    mrs x17, CNTKCTL_EL1
#else
// XNU arm_init has returned from PE_init_platform and the timer hook.
.globl _wfe_timeout_configure
_wfe_timeout_configure:
#endif
    adrp x1, _BootArgs@PAGE
    ldr x1, [x1, _BootArgs@PAGEOFF]
#else
.globl _PE_init_platform
_PE_init_platform:
#endif
    mrs x2, SCTLR_EL1
    mrs x3, TTBR0_EL1
    mrs x4, TTBR1_EL1
    mrs x5, CurrentEL
    adrp x6, _BootArgs@PAGE
    ldr x6, [x6, _BootArgs@PAGEOFF]
    ldr x7, [x1, #24]
    ldr x8, [x1, #0x60]
#ifdef LAB_TRAP_CONTROL
    b _lab_unavailable
#endif
    b _lab_done
.globl _lab_done
_lab_done:
    b _lab_park
_lab_park:
    wfe
    b _lab_park

// Minimal storage for early globals from absent translation units.
.zerofill __DATA,__bss,_bootstrap_pagetables,16384,12
.zerofill __DATA,__bss,_cpu_ttep,8,3
.zerofill __DATA,__bss,_gVirtBase,8,3
.zerofill __DATA,__bss,_SleepToken,64,3
.zerofill __DATA,__bss,_vm_kernel_slide,8,3
#ifndef LAB_STARTUP
.zerofill __DATA,__bss,_startup_phase,8,3
#endif
.globl _bootstrap_pagetables, _cpu_ttep, _gVirtBase, _SleepToken, _vm_kernel_slide, _startup_phase


// All listed out-of-scope references share one address. Calls stop here.
// None of these names represent implemented providers in the full kernel.
.text
.globl _lab_unavailable
_lab_unavailable:
#include "unused.inc"
    b _lab_failed
