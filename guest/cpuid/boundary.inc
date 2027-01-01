// Back the globals used on this path with actual writable storage.
// arm_init selects PAGE_SHIFT_CONST, do_cacheid computes the color count.
.globl _PAGE_SHIFT_CONST, _vm_cache_geometry_colors
.globl _sched_available_cores_lock, _sched_num_psets
.zerofill __DATA,__bss,_PAGE_SHIFT_CONST,8,3
.zerofill __DATA,__bss,_vm_cache_geometry_colors,8,3
.zerofill __DATA,__bss,_sched_available_cores_lock,16,3
.zerofill __DATA,__bss,_sched_num_psets,8,3
.globl _lab_cpuid
.zerofill __DATA,__bss,_lab_cpuid,80,3

#ifdef LAB_RUNNING
#include "../running/boundary.inc"
#else
// Stop at the first running timer clear, before scheduler lock acquisition.
// Sample the virtual registers independently of XNU's parsed globals.
.globl _running_timer_clear
_running_timer_clear:
#endif
    adrp x8, _lab_cpuid@PAGE
    add x8, x8, _lab_cpuid@PAGEOFF
    mrs x9, MIDR_EL1
    mrs x10, CLIDR_EL1
    stp x9, x10, [x8]
    mrs x9, ID_AA64DFR0_EL1
    mrs x11, CSSELR_EL1
    stp x9, x11, [x8, #16]
    msr CSSELR_EL1, xzr
    isb
    mrs x9, CCSIDR_EL1
    mov x12, #1
    msr CSSELR_EL1, x12
    isb
    mrs x10, CCSIDR_EL1
    stp x9, x10, [x8, #32]
    mov x12, #2
    msr CSSELR_EL1, x12
    isb
    mrs x9, CCSIDR_EL1
    msr CSSELR_EL1, x11
    isb
    mrs x10, CSSELR_EL1
    stp x9, x10, [x8, #48]
    mrs x9, ID_AA64MMFR2_EL1
    mrs x10, CTR_EL0
    stp x9, x10, [x8, #64]
