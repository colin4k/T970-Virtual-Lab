// Lab-only freestanding adapter for two unmodified pexpert translation units.
// Keep the original DT bounds checks. No VM, kernel allocator or IOKit is linked.
#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#define __APPLE_API_PRIVATE 1
typedef uintptr_t vm_offset_t;
typedef size_t vm_size_t;
typedef int boolean_t;
#define TRUE 1
#define FALSE 0
#define SECURITY_READ_ONLY_LATE(type) type
static inline bool sum3(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t *out) {
    uintptr_t tmp;
    return __builtin_add_overflow(a,b,&tmp) || __builtin_add_overflow(tmp,c,out);
}
#define os_add3_overflow sum3
_Noreturn void panic(const char *, ...);
#define kalloc_type(T,flags) (panic("no allocator"),(T*)0)
#define kfree_type(T,ptr) panic("no allocator")
char *PE_boot_args(void);
int PE_parse_boot_argn(const char *,void *,int);
int strcmp(const char *,const char *);
int strncmp(const char *,const char *,size_t);
size_t strlen(const char *);
int memcmp(const void *,const void *,size_t);
void *memcpy(void *,const void *,size_t);
