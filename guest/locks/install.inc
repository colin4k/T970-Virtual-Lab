
// The host checks the argument type, callback name and rank of every slot
// before boot. Keep the private group initializer in its own translation unit.
void lab_install_lock(struct startup_entry *e, unsigned i);
extern void lab_unavailable(void) __attribute__((noreturn));
void
lab_install_lock(struct startup_entry *e, unsigned i)
{
    switch (i) {
    case 8: case 23: case 24: case 32: case 37: case 48:
        e->func = __STARTUP_FUNC_CAST(lck_grp_startup_init, NULL);
        break;
    case 9:
        e->func = __STARTUP_FUNC_CAST(lck_rw_startup_init, NULL);
        break;
    case 10: case 26: case 27: case 33:
        e->func = __STARTUP_FUNC_CAST(lck_mtx_startup_init, NULL);
        break;
    case 25:
        e->func = __STARTUP_FUNC_CAST(lck_attr_startup_init, NULL);
        break;
    case 28:
        e->func = __STARTUP_FUNC_CAST(usimple_lock_startup_init, NULL);
        break;
    case 44: case 52:
        e->func = __STARTUP_FUNC_CAST(compact_id_table_init, NULL);
        break;
    case 53:
        e->func = __STARTUP_FUNC_CAST(lck_group_init, );
        break;
    default:
        lab_unavailable();
    }
}
