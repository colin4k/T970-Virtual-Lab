// Test boundary for QEMU only. No C kernel is linked. Park on every exit.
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
.globl _arm_init_cpu, _arm_init_idle_cpu, _phystokv
.globl _panic_unimplemented, _panic_with_thread_kernel_state
_arm_init_cpu:
_arm_init_idle_cpu:
_phystokv:
_panic_unimplemented:
_panic_with_thread_kernel_state:
.globl _lab_failed
_lab_failed:
    b _lab_park

// Observe the MMU transition in place of C arm_init, then call the lab parser.
.globl _arm_init
_arm_init:
    mrs x1, SCTLR_EL1
    mrs x2, TCR_EL1
    mrs x3, TTBR0_EL1
    mrs x4, TTBR1_EL1
    mrs x5, VBAR_EL1
    mrs x6, CurrentEL
    mov x7, sp
    // Translate boot_args, the current instruction, ADT and top stack byte.
    adr x12, _arm_init
    ldr x13, [x0, #0x60]
    sub x14, x7, #1
    at s1e1r, x0
    isb
    mrs x8, PAR_EL1
    at s1e1r, x12
    isb
    mrs x9, PAR_EL1
    at s1e1r, x13
    isb
    mrs x10, PAR_EL1
    at s1e1w, x14
    isb
    mrs x11, PAR_EL1
    b _lab_boundary
.globl _lab_boundary
_lab_boundary:
    b 1f
1:  bl _kernel_test
    b _lab_done
.globl _lab_done
_lab_done:
    b _lab_park
_lab_park:
    wfe
    b _lab_park

// QEMU records x0 at this PC. The early map does not cover the PL011.
.globl _lab_put
_lab_put:
    ret

.zerofill __DATA,__bss,_bootstrap_pagetables,16384,12
.zerofill __DATA,__bss,_cpu_ttep,8,3
.zerofill __DATA,__bss,_const_boot_args,4096,12
.zerofill __DATA,__bss,_gVirtBase,8,3
.zerofill __DATA,__bss,_SleepToken,64,3
.globl _bootstrap_pagetables, _cpu_ttep, _const_boot_args, _gVirtBase, _SleepToken
