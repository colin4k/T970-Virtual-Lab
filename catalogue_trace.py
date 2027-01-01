"""Observe XNU's catalogue with an isolated provider name and no device."""

from inventory import require

PROFILES = ("empty", "bulk", "eager")
POINTS = {
    "catalogue_sample": "_lab_catalogue_snapshot",
    "catalogue_query": "__ZN11IOCatalogue11findDriversEP12OSDictionaryPi",
    "catalogue_add": "__ZN11IOCatalogue10addDriversEP7OSArrayb",
    "catalogue_notify": "__ZN9IOService17catalogNewDriversEP12OSOrderedSet",
    "catalogue_publish": "__ZN6OSKext26sendPersonalitiesToCatalogEbP7OSArray",
    "catalogue_bulk": "__ZN6OSKext33sendAllKextPersonalitiesToCatalogEb",
}


def declare(record, profile):
    require(profile in PROFILES, "unknown catalogue profile")
    record["T970LabPublish"] = "bulk" if profile == "bulk" else "eager"
    if profile != "empty":
        # Intentionally omit CFBundleIdentifier. Check what OSKext supplies.
        record["IOKitPersonalities"] = {
            "T970LabOnly": {
                "IOClass": "T970LabDriver",
                "IOProviderClass": "T970LabNoDevice",
                "IOProbeScore": 970,
            }
        }


def extend(sy, watch):
    for label, name in POINTS.items():
        require(
            name in sy and sy[name] not in watch, "invalid catalogue symbol " + name
        )
        watch[sy[name]] = label


def summarize(rows):
    fields = ("step", "count", "identity", "generation", "eager", "client")
    return {
        "samples": [
            {key: regs[f"X0{i}"] & 0xFFFFFFFF for i, key in enumerate(fields)}
            for name, regs, _ in rows
            if name == "catalogue_sample"
        ],
        "add_matching": [
            regs["X02"] & 0xFF for name, regs, _ in rows if name == "catalogue_add"
        ],
        "bulk_matching": [
            regs["X00"] & 0xFF for name, regs, _ in rows if name == "catalogue_bulk"
        ],
    }
