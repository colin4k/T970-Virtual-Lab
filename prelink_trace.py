"""Observe the collection reader and a lab-only, codeless bundle in QEMU."""

import struct

from inventory import require
from native import VA
from provider_trace import call_return

READ = "__ZN12KLDBootstrap23readPrelinkedExtensionsEP14mach_header_647kc_kind"
LOOP = "__ZN6OSKext26addKextsFromKextCollectionEP14mach_header_64P12OSDictionaryPKcPP6OSData7kc_kind"
ADD = "__ZN6OSKext26addKextsFromKextCollectionEP14mach_header_64P12OSDictionaryPKcR11OSSharedPtrI6OSDataE7kc_kind"
CREATE = "__ZN6OSKext21withPrelinkedInfoDictEP12OSDictionaryb7kc_kind"
INIT = "__ZN6OSKext25initWithPrelinkedInfoDictEP12OSDictionaryb7kc_kind"


def extend(image, sy, watch):
    require(
        all(k in sy for k in (READ, ADD, LOOP, CREATE, INIT)),
        "missing collection symbols",
    )

    def end(sym):
        return min(x for x in sy.values() if x > sy[sym])

    after = call_return(image, sy[READ], sy[ADD], end(READ))
    # The local compiler emits one authenticated virtual call immediately
    # followed by a boolean-result test. Confirm the caller's LR at runtime.
    hits = []
    for addr in range(sy[CREATE], end(CREATE) - 4, 4):
        call, test = struct.unpack_from("<II", image, addr - VA)
        if call & 0xFFFFFC00 == 0xD73F0800 and test & 0xFFF8001F == 0x36000000:
            hits.append(addr + 4)
    require(len(hits) == 1, "unknown prelinked object factory")
    # The optimizer inlines the factory into the collection loop. Locate
    # the same virtual call there and check the live LR against this return.
    call_pair = image[hits[0] - VA - 8 : hits[0] - VA]
    sites = [
        pc + 8
        for pc in range(sy[LOOP], end(LOOP) - 4, 4)
        if image[pc - VA : pc - VA + 8] == call_pair
    ]
    require(len(sites) == 1, "ambiguous inlined bundle initialization")
    for addr, name in [
        (sy[ADD], "addCollection"),
        (after, "addCollection.return"),
        (sy[CREATE], "withInfo"),
        (sy[INIT], "initWithInfo"),
        (sites[0], "initWithInfo.return"),
    ]:
        require(addr not in watch, "overlapping prelink checkpoint")
        watch[addr] = name


def summarize(rows, watch):
    def regs(name):
        return [r for n, r, _ in rows if n == name]

    add = regs("addCollection")
    init = regs("initWithInfo")
    ret = next(pc for pc, n in watch.items() if n == "initWithInfo.return")
    return {
        "primary_calls": sum(r["X00"] == VA for r in add),
        "dictionary_results": [r["X00"] & 255 for r in regs("addCollection.return")],
        "factory_calls": len(regs("withInfo")),
        "init_calls": len(init),
        "matched_callers": sum(r["X30"] == ret for r in init),
        "init_results": [r["X00"] & 255 for r in regs("initWithInfo.return")],
    }
