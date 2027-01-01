
// Lab-only registration in the isolated machine_routines translation unit.
// Use XNU's own callback type and the target compiler for C assignments.
// Boot metadata is checked against the linked table on the host before use.
extern struct startup_entry lab_entries[]
    __SECTION_START_SYM(STARTUP_HOOK_SEGMENT, STARTUP_HOOK_SECTION);
extern struct startup_entry lab_end[]
    __SECTION_END_SYM(STARTUP_HOOK_SEGMENT, STARTUP_HOOK_SECTION);
extern void lab_unavailable(void) __attribute__((noreturn));
void lab_register(void);

#ifdef LAB_TIMEOUTS
#define LAB_COUNT 52
extern void lab_lock_boundary(const void *);
uint64_t lab_before_legacy[2];
static void
lab_legacy(const void *unused)
{
    (void)unused;
    lab_before_legacy[0] = os_atomic_load(&LockTimeOut, relaxed);
    lab_before_legacy[1] = os_atomic_load(&TLockTimeOut, relaxed);
    ml_init_lock_timeout();
}
#else
#define LAB_COUNT 51
#endif

void
lab_register(void)
{
    if (lab_end - lab_entries != LAB_COUNT) {
        lab_unavailable();
    }
    for (unsigned i = 0; i < LAB_COUNT; ++i) {
        struct startup_entry *e = &lab_entries[i];
        if (e->subsystem == STARTUP_SUB_TUNABLES) {
            if (e->arg == NULL) {
                e->func = __STARTUP_FUNC_CAST(ml_unsafe_kernel_text_init, );
            } else if (i == 1 || i == 12 || i == 13) {
                e->func = __STARTUP_FUNC_CAST(kernel_startup_tunable_dt_init, NULL);
            } else {
                e->func = __STARTUP_FUNC_CAST(kernel_startup_tunable_init, NULL);
            }
        } else if (e->subsystem == STARTUP_SUB_TIMEOUTS && e->rank == 0) {
#ifdef LAB_TIMEOUTS
            e->func = __STARTUP_FUNC_CAST(machine_timeout_init, NULL);
        } else if (e->subsystem == STARTUP_SUB_TIMEOUTS && e->rank == STARTUP_RANK_MIDDLE) {
            e->func = lab_legacy;
        } else if (e->subsystem == STARTUP_SUB_LOCKS) {
            e->func = lab_lock_boundary;
#else
            e->func = __STARTUP_FUNC_CAST(machine_timeout_init, NULL);
#endif
        }
    }
}
