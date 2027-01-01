/*
 * Independent TrustCache layout probe for v0.28.
 *
 * Compiled with the kern_trustcache translation unit's own Clang flags so
 * header resolution and configuration macros match the kernel object.  The
 * probe declares constants only; it does not include or modify kern_trustcache.c
 * and it does not emit executable code.  The host reads the constants from
 * LLVM IR produced by `-S -emit-llvm`.
 */
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

#if defined(__has_include)
#if __has_include(<TrustCache/Types.h>)
#define T970_TRUSTCACHE_HAS_TYPES 1
#else
#define T970_TRUSTCACHE_HAS_TYPES 0
#endif
#else
#define T970_TRUSTCACHE_HAS_TYPES 0
#endif

#if T970_TRUSTCACHE_HAS_TYPES
#include <TrustCache/API.h>
#endif

const unsigned int t970_trustcache_probe[] = {
	T970_TRUSTCACHE_HAS_TYPES,
#if T970_TRUSTCACHE_HAS_TYPES
	(unsigned int)sizeof(TrustCacheMutableRuntime_t),
	(unsigned int)__alignof__(TrustCacheMutableRuntime_t),
	(unsigned int)__builtin_offsetof(TrustCacheMutableRuntime_t, loadableTCHead),
	(unsigned int)sizeof(TrustCacheRuntime_t),
	(unsigned int)__alignof__(TrustCacheRuntime_t),
	(unsigned int)__builtin_offsetof(TrustCacheRuntime_t, image4RT),
	(unsigned int)__builtin_offsetof(TrustCacheRuntime_t, allowSecondStaticTC),
	(unsigned int)__builtin_offsetof(TrustCacheRuntime_t, allowEngineeringTC),
	(unsigned int)__builtin_offsetof(TrustCacheRuntime_t, allowLegacyTC),
	(unsigned int)__builtin_offsetof(TrustCacheRuntime_t, staticTCHead),
	(unsigned int)__builtin_offsetof(TrustCacheRuntime_t, engineeringTCHead),
	(unsigned int)__builtin_offsetof(TrustCacheRuntime_t, mutableRT),
	(unsigned int)sizeof(TrustCache_t),
	(unsigned int)__alignof__(TrustCache_t),
	(unsigned int)__builtin_offsetof(TrustCache_t, next),
	(unsigned int)__builtin_offsetof(TrustCache_t, prev),
	(unsigned int)__builtin_offsetof(TrustCache_t, type),
	(unsigned int)__builtin_offsetof(TrustCache_t, moduleSize),
	(unsigned int)__builtin_offsetof(TrustCache_t, module),
#else
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
#endif
};
