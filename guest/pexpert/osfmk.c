// Standalone EL1 probe. No scheduler or lock startup.
#ifndef LAB_TOPOLOGY
boot_args *BootArgs;
extern uint64_t ml_get_booter_memory_size(void);
extern char ml_get_current_core_type(void);
struct lck_grp_spec;
struct lck_mtx_startup_spec;
void lck_grp_startup_init(struct lck_grp_spec *spec) { panic("lock group startup"); }
void lck_mtx_startup_init(struct lck_mtx_startup_spec *spec) { panic("mutex startup"); }

static void memory_case(const char *label, uint64_t expected) {
    uint64_t got = ml_get_booter_memory_size();
    say("OSFMK: "); say(label); say("="); hex(got); say("\n");
    if (got != expected) panic("memory accounting");
}

static void check_memory(boot_args *args) {
    if (args->memSize != 640ULL << 20 || args->memSizeActual != args->memSize)
        panic("loader memory");
    BootArgs = args;
    memory_case("live", 0);
    // Boundary cases use only a private copy of the argument block.
    static boot_args sample;
    memcpy(&sample, args, sizeof(sample));
    BootArgs = &sample;
    sample.memSizeActual = 0;
    memory_case("unspecified", 128ULL << 20);
    sample.memSizeActual = 704ULL << 20;
    memory_case("extra", 64ULL << 20);
    sample.memSizeActual = 624ULL << 20;
#ifdef LAB_MEMORY_CONTROL
    memory_case("excluded", UINT64_MAX - (16ULL << 20) + 1);
#else
    memory_case("excluded", 0);
#endif
    BootArgs = args;
    if (ml_get_current_core_type() != '-') panic("unexpected AMP");
}

#else
extern void lab_setup_topology(void);
extern void ml_parse_cpu_topology(void);
extern unsigned ml_get_cpu_count(void);
extern unsigned ml_get_cluster_count(void);
extern int ml_get_boot_cpu_number(void);
extern int ml_get_cpu_number(uint32_t);
extern int ml_get_cluster_number(uint32_t);
extern unsigned ml_get_cpu_number_local(void);

#ifdef LAB_TABLET
extern int lab_verify_clusters(void);
#endif
#ifdef LAB_SMP
#include "smp.c"
#endif
static void check_topology(void) {
    lab_setup_topology();
    ml_parse_cpu_topology();
    unsigned count = ml_get_cpu_count();
    unsigned clusters = ml_get_cluster_count();
    say("OSFMK: cpus="); hex(count); say(" clusters="); hex(clusters); say("\n");
#ifdef LAB_TABLET
    if (count != 8 || clusters != 3 || ml_get_boot_cpu_number() != 0 ||
        ml_get_cpu_number_local() != 0) panic("tablet boot CPU");
    for (int i = 0; i < 8; i++)
        if (ml_get_cpu_number(i) != i || ml_get_cluster_number(i) != (i<4 ? 0 : i<7 ? 1 : 2))
            panic("tablet CPU mapping");
    if (ml_get_cpu_number(8) != -1 || !lab_verify_clusters()) panic("tablet masks");
    say("OSFMK: boot=0 local=0 map=00001112 masks=0f,70,80 missing=8\n");
#ifdef LAB_SMP
    check_smp();
#endif
#else
    if (count != 4 || clusters != 1 || ml_get_boot_cpu_number() != 0 ||
        ml_get_cpu_number_local() != 0) panic("boot CPU");
    for (int i = 0; i < 4; i++)
        if (ml_get_cpu_number(i) != i || ml_get_cluster_number(i) != 0)
            panic("CPU mapping");
    if (ml_get_cpu_number(4) != -1) panic("unexpected CPU");
    say("OSFMK: boot=0 local=0 map=0123 missing=4\n");
#endif
}
#endif
