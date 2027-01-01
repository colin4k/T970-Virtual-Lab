// Passive queries against one provider name that has no device in the lab.
extern "C" void lab_catalogue_snapshot(unsigned, unsigned, unsigned, unsigned, unsigned, unsigned);
extern "C" __attribute__((noinline)) void
lab_catalogue_snapshot(unsigned step, unsigned count, unsigned identity,
    unsigned generation, unsigned eager, unsigned client)
{
    __asm__ volatile("" : : "r"(step), "r"(count), "r"(identity),
        "r"(generation), "r"(eager), "r"(client) : "memory");
}

static bool lab_eager(void)
{
    OSSharedPtr<OSKext> client = OSKext::lookupKextWithIdentifier("org.t970lab.StartProbe");
    if (!client) return false;
    auto *policy = OSDynamicCast(OSString, client->getPropertyForHostArch("T970LabPublish"));
    return policy && policy->isEqualTo("eager");
}

static void lab_catalogue(unsigned step)
{
    SInt32 generation = -1;
    unsigned count = ~0u;
    unsigned identity = 0;
    auto query = OSDictionary::withCapacity(1);
    auto provider = OSString::withCString("T970LabNoDevice");
    if (query && provider && query->setObject("IOProviderClass", provider.get())) {
        auto found = gIOCatalogue->findDrivers(query.get(), &generation);
        if (found) {
            count = found->getCount();
            auto *row = count == 1 ? OSDynamicCast(OSDictionary, found->getObject(0U)) : nullptr;
            if (row) {
                auto *bundle = OSDynamicCast(OSString, row->getObject("CFBundleIdentifier"));
                auto *driver = OSDynamicCast(OSString, row->getObject("IOClass"));
                if (bundle && bundle->isEqualTo("org.t970lab.StartProbe")) identity |= 1;
                if (driver && driver->isEqualTo("T970LabDriver")) identity |= 2;
            }
        }
    }
    lab_catalogue_snapshot(step, count, identity, generation, lab_eager(),
        lab_state("org.t970lab.StartProbe"));
}
