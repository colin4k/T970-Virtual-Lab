#include <stdint.h>
#include <stdbool.h>
#define XNU_KERNEL_PRIVATE 1
#define DEVELOPMENT 1
#define __enum_decl(name, type, ...) typedef enum : type __VA_ARGS__ name
#include "upsi.h"
extern void panic(const char *, ...) __attribute__((noreturn));
#define assert(expr) do { if (!(expr)) panic("invalid stage"); } while (0)
#include "stage.inc"
