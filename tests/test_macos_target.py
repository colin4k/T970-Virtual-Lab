import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools/xnu"))
import macos_target as target


class Target(unittest.TestCase):
    def test_jump(self):
        code = """compressor_needs_to_swap()
{
	bool should_swap = false;
	goto check_if_low_space;
#if CONFIG_JETSAM
	bool compressor_is_thrashing = false;
#endif
check_if_low_space:
"""
        changed = target.before_jump(code)
        self.assertLess(
            changed.index("bool compressor_is_thrashing"), changed.index("goto")
        )
        self.assertIn("CONFIG_JETSAM && XNU_TARGET_OS_OSX && __arm64__", changed)
        self.assertRaises(ValueError, target.before_jump, code + code)
        self.assertRaises(ValueError, target.before_jump, changed)

    def test_changed_patch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            patch = root / "bad.patch"
            patch.write_text("unexpected")
            self.assertRaisesRegex(
                ValueError, "unexpected macOS target patch", target.apply, root, patch
            )

    @unittest.skipUnless(os.getenv("T970_TEST_TARGET"), "requires prepared XNU sources")
    def test_profile(self):
        work = Path(os.environ["T970_TEST_TARGET"]).resolve()
        patch = (
            work
            / "core/profiles/os/macos-27.3-26C5035r/patches/xnu-12377/macos-target-kernel.patch"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "kernel"
            for name in target.EXPECTED:
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(work / "xnu" / name, root / name)
            target.apply(root, patch)
            stamp = (root / target.VM).stat().st_mtime_ns
            target.apply(root, patch)
            self.assertEqual((root / target.VM).stat().st_mtime_ns, stamp)
            self.assertEqual(
                {name: target.digest(root / name) for name in target.EXPECTED},
                target.EXPECTED,
            )
