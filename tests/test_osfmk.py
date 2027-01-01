import json
import os
import unittest
from pathlib import Path
from unittest.mock import patch

import handoff as h
from tools.xnu import topology as t
from tools.xnu.cluster_negative import experiment, wrong_cluster

ROOT = Path(__file__).resolve().parents[1]


def report(name):
    return json.loads((ROOT / "reports" / (name + ".json")).read_text())


class MachineProbe(unittest.TestCase):
    def test_pinned_inputs(self):
        for data in (b"", b"other tree"):
            with self.assertRaises(ValueError):
                t.cpu_tree(data, True)
            with self.assertRaises(ValueError):
                t.probe_source(data, True)
            with self.assertRaises(ValueError):
                wrong_cluster(data)

    def test_cluster_change(self):
        with patch.object(t, "FIXTURE", t.hashlib.sha256(bytes(8)).hexdigest()):
            tablet = t.cpu_tree(bytes(8), True)
            self.assertEqual(tablet[:8], b"\x01\0\0\0\x02\0\0\0")
            changed = wrong_cluster(tablet)
            self.assertEqual(len(tablet), len(changed))
            self.assertEqual(sum(x != y for x, y in zip(tablet, changed)), 1)
            self.assertRaises(ValueError, wrong_cluster, changed)
            self.assertRaises(ValueError, wrong_cluster, t.cpu_tree(bytes(8)))

    def test_board_limit_scoped(self):
        key = b"#define MAX_CPU_CLUSTERS               2"
        src = (
            key
            + b"\n#ifdef ARM64_BOARD_CONFIG_BCM2837\n"
            + key
            + b"\n#endif  /* ARM64_BOARD_CONFIG_BCM2837 */\n"
            + key
        )
        result = t.tablet_limits(src)
        self.assertEqual(result.count(key), 2)
        self.assertTrue(result.startswith(key) and result.endswith(key))
        self.assertRaises(ValueError, t.tablet_limits, result)

    def test_topology_transcript(self):
        runs = report("osfmk-tablet")["bsd"]
        normal = next(run for run in runs if run["case"] == "bsd-970")
        log = "\n".join(normal["serial_excerpt"])
        self.assertTrue(h.verdict(log, "bsd-970", True, "tablet")["passed"])
        for wrong in (
            log.replace("00001112", "00001111"),
            log.replace("0f,70,80", "0f,f0,00"),
            log + "\n" + h.TABLET[0],
            log.replace(h.TABLET[0], ""),
        ):
            self.assertFalse(h.verdict(wrong, "bsd-970", True, "tablet")["passed"])
        self.assertFalse(h.verdict(log, "bsd-970", True, "topology")["passed"])

    def test_accounting_regression(self):
        for mode, other in (("control", "accounting"), ("accounting", "control")):
            for run in report("osfmk-" + mode)["bsd"]:
                log = "\n".join(run["serial_excerpt"])
                self.assertEqual(run["accounting_wrap_observed"], mode == "control")
                self.assertTrue(h.verdict(log, run["case"], True, mode)["passed"])
                self.assertFalse(h.verdict(log, run["case"], True, other)["passed"])

    def test_osfmk_artifacts(self):
        for mode, stage in (
            ("control", "combined"),
            ("accounting", "components"),
            ("topology", "components"),
            ("tablet", "tablet"),
        ):
            build = report("build-" + stage)
            versions = report("osfmk-" + mode)["bsd"]
            self.assertEqual({r["case"] for r in versions}, set(h.BSD_CASES))
            self.assertEqual(len({r["build"]["image_sha256"] for r in versions}), 1)
            for run in versions:
                self.assertTrue(run["passed"])
                self.assertFalse(run["xnu_booted"])
                self.assertEqual(run["build"]["abi_warnings"], 0)
                self.assertEqual(run["build"]["osfmk_mode"], mode)
                self.assertEqual(
                    run["topology_verified"],
                    mode in ("topology", "tablet") and run["case"] == "bsd-970",
                )
                for group, section in (
                    ("osfmk", "machine_checks"),
                    ("bsd", "bsd_dependencies"),
                    ("pexpert", "pexpert_dependencies"),
                ):
                    for name, digest in run["build"][group + "_objects"].items():
                        entry = build[section][group + "/DEVELOPMENT/" + name]
                        self.assertEqual(
                            (digest, 2, 128),
                            (entry["sha256"], entry["subtype"], entry["caps"]),
                        )
                if mode == "tablet":
                    self.assertEqual((run["cpus"], run["memory_mib"]), (8, 8192))
                    self.assertEqual(
                        run["build"]["image_sha256"],
                        report("cluster-negative")["image_sha256"],
                    )

    def test_compile_only(self):
        failed = report("build-combined")
        check = report("build-thread-state")
        self.assertEqual(
            failed["osfmk_sources"]["arm64/status.c"],
            check["osfmk_sources"]["arm64/status.c"],
        )
        self.assertIn("pmap_sign_user_ptr", failed["diagnostics"]["missing_functions"])
        self.assertNotEqual(
            failed["board_headers"]["BCM2837.h"], check["board_headers"]["BCM2837.h"]
        )
        self.assertEqual(check["compiler_error_count"], 0)
        self.assertIn("osfmk/DEVELOPMENT/status.o", check["machine_checks"])
        self.assertFalse(check["kernel_link_output_present"])

    @unittest.skipUnless(os.getenv("T970_TEST_TABLET"), "requires tablet probe")
    def test_wrong_cluster_guest(self):
        result = experiment(Path(os.environ["T970_TEST_TABLET"]))
        self.assertTrue(result["expected_rejection_observed"], result)
