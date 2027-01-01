"""Apply the pinned UniXNU macOS target changes to the disposable full build."""

import hashlib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PATCH = "f182317b88d22160938c605582655a4b396a29064cb8e0eebf806c94881c0f64"
VM = "osfmk/vm/vm_compressor.c"
EXPECTED = {
    VM: "129dcdd982589f720e3051079368e9e940fe1e0dc7321ac5ed95b1e5a702d01a",
    "osfmk/vm/vm_compressor_backing_store.c": "d21ce5cc8bae7e50dd6dc0c476299ffefffdc770066993b378818709594e8498",
    "bsd/kern/syscalls.master": "fafaee9dec93fb60f1d25e72cae6bd168f4fa130186cf987ae924bb98cc91b4f",
    "bsd/sys/mman.h": "a9cc6514ab71e9723c0d84847a161cbbf4d2c64157aba308afe7a0554c9989f4",
}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def before_jump(code):
    # In this profile two gotos can otherwise skip the new initialization.
    old = "#if CONFIG_JETSAM\n\tbool compressor_is_thrashing = false;\n#endif\n"
    start = "compressor_needs_to_swap()\n{\n\tbool should_swap = false;"
    if code.count(old) != 1 or code.count(start) != 1:
        raise ValueError("unexpected compressor source")
    moved = old.replace(
        "#if CONFIG_JETSAM", "#if CONFIG_JETSAM && XNU_TARGET_OS_OSX && __arm64__"
    )
    return code.replace(old, "").replace(
        start, start.replace("\tbool should_swap", moved + "\tbool should_swap")
    )


def apply(root, patch):
    if digest(patch) != PATCH:
        raise ValueError("unexpected macOS target patch")
    if all(digest(root / name) == value for name, value in EXPECTED.items()):
        return
    with tempfile.TemporaryDirectory(dir=root.parent) as tmp:
        stage = Path(tmp)
        for name in EXPECTED:
            (stage / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(root / name, stage / name)
        subprocess.run(["git", "apply", patch.resolve()], cwd=stage, check=True)
        (stage / VM).write_text(before_jump((stage / VM).read_text()))
        if any(digest(stage / name) != value for name, value in EXPECTED.items()):
            raise ValueError("unexpected macOS target patch output")
        for name in EXPECTED:
            (stage / name).replace(root / name)


if __name__ == "__main__":
    apply(Path(sys.argv[1]), Path(sys.argv[2]))
