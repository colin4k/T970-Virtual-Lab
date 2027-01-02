/*
 * Independent TrustCache return-ABI and fault-site probe for v0.29.
 *
 * Compiled with the kern_trustcache translation unit's own Clang arguments so
 * header resolution and configuration macros match the kernel object.  The
 * probe only declares constants and string literals; it emits no executable
 * code and never modifies the kernel sources.  The host reads the constants
 * from LLVM IR (`-S -emit-llvm`) and combines them with the SHA-256 digests
 * of the included headers, the fault-site anchors and the cache-container
 * layout into the return ABI JSON consumed by:
 *
 *   - image4_boot.fault_rules() / boot_evidence.resolve_fault_rules()
 *   - boot_runs.resolve_build()
 *   - trustcache_boot.fault_rules_for()
 *
 * Fault-site anchors (section "fault sites" of the produced JSON) record, for
 * each of null-iokit-node and static-cache-search-fault: the published site
 * offset, the expected 4-byte instruction at the site, the expected ESR class
 * and direction (read/write) and the FAR rule ("null" or "effective").  The
 * symbol that contains each site is resolved from the member symbol table at
 * run time and never hard-coded here.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#if defined(__has_include)
#if __has_include(<TrustCache/Return.h>)
#define T970_RETURN_HEADER 1
#include <TrustCache/Return.h>
#else
#define T970_RETURN_HEADER 0
#endif
#if __has_include(<TrustCache/Types.h>)
#define T970_TYPES_HEADER 1
#include <TrustCache/Types.h>
#else
#define T970_TYPES_HEADER 0
#endif
#if __has_include(<TrustCache/API.h>)
#define T970_API_HEADER 1
#include <TrustCache/API.h>
#else
#define T970_API_HEADER 0
#endif
#else
#define T970_RETURN_HEADER 0
#define T970_TYPES_HEADER 0
#define T970_API_HEADER 0
#endif

/*
 * Return bytes registered by the specification (public Return.h):
 *   00 Success, 01 Error, 20-28 Overflow..LinkedListCorrupted,
 *   A0-AA Image4 Expired..DecodeError, AF Image4UnknownError.
 * FF is the sentinel and is deliberately absent from this table.
 */
const unsigned char t970_return_error_codes[] = {
	0x00, 0x01, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25,
	0x26, 0x27, 0x28, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4,
	0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xaf,
};

const char t970_return_error_names[] =
	"Success\0Error\0Overflow\0Unsupported\0InvalidModule\0Duplicate\0"
	"NotFound\0InvalidArguments\0InsufficientLength\0NotPermitted\0"
	"LinkedListCorrupted\0Expired\0UnknownFormat\0WrongObject\0WrongCrypto\0"
	"ManifestViolation\0PayloadViolation\0PermissionDenied\0"
	"NoChipAvailable\0NoNonceAvailable\0NoDeviceAvailable\0DecodeError\0"
	"Image4UnknownError";

/*
 * Cache container entry sizes per format version (bytes):
 * 24-byte module header plus entry_count entries of 20/22/24 bytes.
 */
const unsigned int t970_cache_entry_sizes[] = {20, 22, 24};
const unsigned char t970_cache_versions[] = {0, 1, 2};

/*
 * Presence flags, header availability and the packed return layout.  The
 * component/error/uniqueError offsets are only available when the public
 * Return.h header declares TCReturn_t; otherwise the host refuses admission
 * with abi-invalid instead of guessing a layout.
 */
const unsigned int t970_return_probe[] = {
	T970_RETURN_HEADER,
	T970_TYPES_HEADER,
	T970_API_HEADER,
	sizeof(unsigned char),
	sizeof(uint32_t),
#if T970_RETURN_HEADER
	(unsigned int)sizeof(TCReturn_t),
	(unsigned int)__alignof__(TCReturn_t),
	(unsigned int)__builtin_offsetof(TCReturn_t, component),
	(unsigned int)__builtin_offsetof(TCReturn_t, error),
	(unsigned int)__builtin_offsetof(TCReturn_t, uniqueError),
#else
	0, 0, 0, 0, 0,
#endif
	sizeof(t970_return_error_codes),
	sizeof(t970_return_error_names),
	sizeof(t970_cache_entry_sizes),
	sizeof(t970_cache_versions),
};

/*
 * Compile-time assertion that the probe stays below the 32-bit return word:
 * every registered error fits in the error byte.
 */
typedef char t970_return_error_byte_check[
	(sizeof(t970_return_error_codes) <= 32) ? 1 : -1];

/*
 * Fault-site expectations are host data, not compiled constants: the published
 * site offsets, the expected instruction words and the expected ESR values come
 * from the frozen v0.27/v0.28 records.  The host merges them with the header
 * digests and the layout above into:
 *
 * {
 *   "schema": "trustcache-return-abi-1",
 *   "layout": {"component": {"shift": s, "bits": b},
 *              "error": {"shift": s, "bits": b},
 *              "uniqueError": {"shift": s, "bits": b}},
 *   "error_table": {"00": "Success", ...},
 *   "cache_types": ["0", "1", "2"],
 *   "fault_sites": [
 *     {"name": "null-iokit-node", "symbol": null, "site_rel": 1234,
 *      "instruction": "deadbeef", "esr": "0x96000005", "access": "read",
 *      "far_rule": "null", "requires_events": []},
 *     {"name": "static-cache-search-fault", "symbol": null, "site_rel": 1234,
 *      "instruction": "deadbeef", "esr": "0x96000005", "access": "read",
 *      "far_rule": "effective",
 *      "requires_events": ["amfi.return", "_load_static_trust_cache"]}
 *   ]
 * }
 */
