// Isolated QEMU fixture only. XNU supplies arm_init and cpu_data_init.
// No wake path, scheduler or complete VM subsystem.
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
// XNU arm_init has returned from PE_init_platform and the timer hook.
.globl _wfe_timeout_configure
_wfe_timeout_configure:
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
.zerofill __DATA,__bss,_startup_phase,8,3
.globl _bootstrap_pagetables, _cpu_ttep, _gVirtBase, _SleepToken, _vm_kernel_slide, _startup_phase


// All listed out-of-scope references share one address. Calls stop here.
// None of these names represent implemented providers in the full kernel.
.text
.globl _lab_unavailable
_lab_unavailable:
#include "unused.inc"
    b _lab_failed
