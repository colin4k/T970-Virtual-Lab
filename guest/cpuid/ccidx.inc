// Isolated lab adapter for XNU's 32-bit CCSIDR consumer. Preserve the
// hardware values, translate only the field positions, never truncate.
    uint64_t features;
    __asm__ volatile ("mrs %0, ID_AA64MMFR2_EL1" : "=r" (features));
    uint64_t format = (features >> 20) & 15;
    if (format == 0) {
        return (uint32_t)ccsidr;
    }
    uint64_t ways_minus_one = (ccsidr >> 3) & 0x1fffff;
    uint64_t sets_minus_one = (ccsidr >> 32) & 0xffffff;
    if (format != 1 || ways_minus_one > 0x3ff || sets_minus_one > 0x7fff ||
        (ways_minus_one + 1) * (sets_minus_one + 1) * (16ULL << (ccsidr & 7)) > 0xffffffffULL) {
        __builtin_trap();
    }
    return (uint32_t)((sets_minus_one << 13) | (ways_minus_one << 3) | (ccsidr & 7));
