// Compiled only in a private copy of bootstrap.cpp for the QEMU experiment.
static unsigned lab_state(const char *name)
{
    OSSharedPtr<OSKext> kext = OSKext::lookupKextWithIdentifier(name);
    if (!kext) return 0;
    return 1u | (kext->isLoaded() ? 2u : 0u) |
           (kext->isStarted() ? 4u : 0u) | (kext->isCPPInitialized() ? 8u : 0u);
}

extern "C" void lab_state_snapshot(unsigned, unsigned, unsigned, unsigned);
extern "C" __attribute__((noinline)) void
lab_state_snapshot(unsigned step, unsigned target, unsigned client, unsigned source)
{
    __asm__ volatile("" : : "r"(step), "r"(target), "r"(client), "r"(source) : "memory");
}

// Optional IO catalogue observer goes here.

static void lab_lifecycle(void)
{
    const char *const client = "org.t970lab.StartProbe";
    const char *const source = "org.t970lab.TickSource";
    const unsigned order[] = {1, 2, 1, 1, 2};
    unsigned step = 0;
    lab_state_snapshot(step, 0, lab_state(client), lab_state(source));
#ifdef T970_LAB_CATALOGUE
    lab_catalogue(0);
    const auto matching = static_cast<OSKextExcludeLevel>(
        lab_eager() ? kOSKextExcludeNone : kOSKextExcludeAll);
#endif
    for (unsigned target : order) {
        const char *name = target == 1 ? client : source;
#ifdef T970_LAB_CATALOGUE
        lab_probe_result(OSKext::loadKextWithIdentifier(name, false, false,
            kOSKextExcludeNone, matching));
#else
        lab_probe_result(OSKext::loadKextWithIdentifier(name, false));
#endif
        lab_state_snapshot(++step, target, lab_state(client), lab_state(source));
#ifdef T970_LAB_CATALOGUE
        lab_catalogue(step);
#endif
    }
}
