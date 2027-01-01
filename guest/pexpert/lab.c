// QEMU virt only. Exercise the unmodified XNU argument and device-tree parsers.
#include <pexpert/arm64/boot.h>
#include <pexpert/device_tree.h>
_Static_assert(sizeof(boot_args) == 0x480, "unexpected boot_args size");
_Static_assert(offsetof(boot_args, deviceTreeP) == 0x60, "unexpected ADT offset");
_Static_assert(offsetof(boot_args, CommandLine) == 0x6c, "unexpected command line offset");

static char *cmdline;
char *PE_boot_args(void) { return cmdline; }
size_t strlen(const char *s) {
    const char *p=s;
    while (*p) p++;
    return (size_t)(p-s);
}
int strncmp(const char *a, const char *b, size_t n) {
    while (n--) {
        int diff=(unsigned char)*a-(unsigned char)*b;
        if (diff || !*a) return diff;
        a++; b++;
    }
    return 0;
}
int strcmp(const char *a, const char *b) { return strncmp(a,b,SIZE_MAX); }
int memcmp(const void *x,const void *y,size_t n) {
    const uint8_t *a=x,*b=y;
    while (n--) {int d=*a++ - *b++; if (d) return d;}
    return 0;
}
void *memcpy(void *dst,const void *src,size_t n) {
    uint8_t *d=dst;
    const uint8_t *s=src;
    while(n--) *d++=*s++;
    return dst;
}

#ifdef LAB_NATIVE
extern void lab_put(unsigned byte);
static void put(char c) { lab_put((unsigned char)c); }
#else
static void put(char c) {
    volatile uint32_t *uart=(volatile uint32_t *)0x09000000;
    while (uart[6] & (1u << 5)) {}
    uart[0]=(unsigned char)c;
}
#endif
static void say(const char *s) { while (*s) put(*s++); }
static void hex(uint64_t v) {
    for(int i=60; i>=0; i-=4) put("0123456789abcdef"[(v>>i)&15]);
}
_Noreturn void panic(const char *msg,...) {
    say("PE: FAIL "); say(msg); say("\n");
    for(;;) __asm__ volatile("wfe");
}
#define READ_REG(name) ({uint64_t v; __asm__ volatile("mrs %0, " #name:"=r"(v)); v;})
#ifdef LAB_TOPOLOGY
static void check_topology(void);
#endif
void lab_main(boot_args *args) {
    say("PE: ENTER\n");
    say("PE: ISAR1="); hex(READ_REG(ID_AA64ISAR1_EL1));
    say(" ISAR2="); hex(READ_REG(S3_0_C0_C6_2));
    say(" MMFR0="); hex(READ_REG(ID_AA64MMFR0_EL1)); say("\n");
#ifdef LAB_NATIVE
    if (!(READ_REG(SCTLR_EL1)&1) || args->memSize < sizeof(*args) ||
        (uintptr_t)args - args->virtBase > args->memSize - sizeof(*args))
        panic("virtual boot_args");
#else
    if (READ_REG(SCTLR_EL1)&1) panic("identity entry expected");
#endif
    if (args->Version!=2 || args->Revision!=2 ||
        args->memSize!=0x28000000 || args->memSizeActual!=args->memSize)
        panic("ABI");
    cmdline=args->CommandLine;
    if (cmdline[BOOT_LINE_LENGTH-1]) panic("command line");
    int mode=0;
    if (!PE_parse_boot_argn("t970lab",&mode,sizeof(mode)))
        panic("boot argument");
    if (mode == 971) {
        say("PE: REJECT_ARGUMENT t970lab=971\n");
        return;
    }
    if (mode != 970) panic("unexpected value");
    say("PE: PE_parse_boot_argn t970lab=970\n");
    uintptr_t offset=(uintptr_t)args->deviceTreeP-args->virtBase;
    if (offset>=args->memSize || !args->deviceTreeLength ||
        args->deviceTreeLength>args->memSize-offset) panic("tree range");
#ifdef LAB_NATIVE
    SecureDTInit((void *)args->deviceTreeP,args->deviceTreeLength);
#else
    SecureDTInit((void *)(args->physBase+offset),args->deviceTreeLength);
#endif
    DTEntry chosen,map;
    const void *val;
    unsigned int n;
    uint64_t window;
    if (SecureDTLookupEntry(NULL,"/chosen",&chosen)!=kSuccess ||
        SecureDTGetProperty(chosen,"darwinboot-memory-size",&val,&n)!=kSuccess ||
        n!=sizeof(window)) panic("chosen");
    memcpy(&window,val,n);
    if(window!=args->memSize) panic("memory window");
    say("PE: SecureDTGetProperty window=640MiB\n");
    if (SecureDTLookupEntry(NULL,"/chosen/memory-map",&map)!=kSuccess ||
        SecureDTGetProperty(map,"RAMDisk",&val,&n)!=kSuccess || n!=16)
        panic("ramdisk property");
    uint64_t range[2];
    memcpy(range,val,16);
    if(range[1]!=0x4000 || range[0]-args->physBase>window-range[1])
        panic("ramdisk range");
#ifdef LAB_NATIVE
    range[0] = args->virtBase + (range[0] - args->physBase);
#endif
    if(memcmp((void *)range[0],"DRAMDISK",8)) panic("ramdisk data");
#ifdef LAB_TOPOLOGY
    check_topology();
#endif
    say("PE: RAMDisk=16384\nPE: XNU_PEXPERT_PASS\n");
}
