// QEMU virt, EL1, PSCI via HVC. This test never sends IPIs to physical hardware.
extern int ml_get_cluster_number_local(void);

struct sample {
    uint64_t state;
    uint64_t affinity;
    uint64_t level;
    unsigned logical;
    int cluster;
} __attribute__((aligned(64)));
static struct sample samples[8];
static uint64_t release_all;

static void identify(struct sample *slot) {
    slot->affinity = READ_REG(MPIDR_EL1) & 0xff00ffffffULL;
    slot->level = READ_REG(CurrentEL) >> 2;
    slot->logical = ml_get_cpu_number_local();
    slot->cluster = ml_get_cluster_number_local();
}

void lab_report_core(uint64_t cpu) {
    struct sample *slot = &samples[cpu];
    identify(slot);
    __atomic_store_n(&slot->state, 1, __ATOMIC_RELEASE);
    while (!__atomic_load_n(&release_all, __ATOMIC_ACQUIRE))
        __asm__ volatile("yield");
    __atomic_store_n(&slot->state, 2, __ATOMIC_RELEASE);
}

static int64_t cpu_on(unsigned cpu) {
    register uint64_t fn __asm__("x0") = 0xc4000003ULL;
    register uint64_t id __asm__("x1") = cpu;
    register uint64_t pc __asm__("x2");
    register uint64_t slot __asm__("x3") = cpu;
    // Construct the current physical entry PC before any virtual mapping.
    __asm__ volatile("adrp %0, _lab_secondary@PAGE\n"
                     "add %0, %0, _lab_secondary@PAGEOFF" : "=r"(pc));
    __asm__ volatile("dsb sy\n"
                     "hvc #0" : "+r"(fn), "+r"(id), "+r"(pc), "+r"(slot)
                     : : "memory", "cc", "x4", "x5", "x6", "x7", "x8",
                         "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17");
    return (int64_t)fn;
}

static void await_cores(uint64_t state) {
    uint64_t begin = READ_REG(CNTVCT_EL0);
    uint64_t limit = 10 * READ_REG(CNTFRQ_EL0);
    for (unsigned cpu=1; cpu<8; cpu++) {
        while (__atomic_load_n(&samples[cpu].state, __ATOMIC_ACQUIRE) != state) {
            if (READ_REG(CNTVCT_EL0) - begin > limit) panic("secondary timeout");
            __asm__ volatile("yield");
        }
    }
}

static void check_smp(void) {
    identify(&samples[0]);
    for (unsigned cpu=1; cpu<8; cpu++) {
        int64_t rc = cpu_on(cpu);
        if (rc) {
            say("SMP: CPU_ON id="); put('0'+cpu); say(" rc="); hex(rc); say("\n");
            panic("CPU_ON");
        }
    }
    await_cores(1);
    for (unsigned cpu=0; cpu<8; cpu++) {
        struct sample *s = &samples[cpu];
        say("SMP: slot="); put('0'+cpu);
        say(" affinity="); hex(s->affinity);
        say(" el="); put('0'+s->level);
        say(" logical="); put('0'+s->logical);
        say(" cluster="); put('0'+s->cluster); say("\n");
        if (s->affinity != cpu || s->level != 1 || s->logical != cpu ||
            s->cluster != (cpu<4 ? 0 : cpu<7 ? 1 : 2)) panic("secondary identity");
    }
    __atomic_store_n(&release_all, 1, __ATOMIC_RELEASE);
    await_cores(2);
    say("SMP: secondaries=7 released=7\n");
}
