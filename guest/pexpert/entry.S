// Freestanding Mach-O entry. DarwinBoot provides a physical boot_args pointer in x0.
.text
.p2align 2
.globl _lab_start
_lab_start:
    adrp x9, _lab_stack@PAGE
    add x9, x9, _lab_stack@PAGEOFF
    add sp, x9, #4, lsl #12
#ifdef LAB_BSD
    bl _kernel_test
#else
    bl _lab_main
#endif
1:  wfe
    b 1b
.zerofill __DATA,__bss,_lab_stack,16384,4

#ifdef LAB_SMP
// QEMU virt PSCI CPU_ON passes the requested slot number in x0.
// Each secondary has a private 16 KiB stack. Slot 0 is never assigned.
.text
.p2align 4
.globl _lab_secondary
_lab_secondary:
    msr daifset, #15
    cmp x0, #1
    b.lo 2f
    cmp x0, #7
    b.hi 2f
    adrp x9, _lab_secondary_stacks@PAGE
    add x9, x9, _lab_secondary_stacks@PAGEOFF
    add x9, x9, x0, lsl #14
    mov sp, x9
    bl _lab_report_core
2:  wfe
    b 2b
.zerofill __DATA,__bss,_lab_secondary_stacks,114688,6
#endif
