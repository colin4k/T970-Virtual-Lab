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
