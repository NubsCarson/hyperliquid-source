"""RE-002 #11389 / #3926: exact match & unwind closure for tokio 1.53.1 list::Tx<Timed>::push (0x581aab0)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-002-i11389-tokio-push-581aab0-match"
PRIOR_PKT = ROOT / "research/work-items/RE-002-node115-p06-tokio-push-arc-string"
SHARD = ROOT / "research/byte-windows/dep-p06-tokio-push-arc-string.json"
INDEX = ROOT / "research/byte-windows.json"

sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))
import test_committed_evidence_text as ev_text  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry as ur  # noqa: E402


class TokioPush581aab0Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rec = json.loads((PKT / "records.json").read_text(encoding="utf-8"))
        cls.shard = json.loads(SHARD.read_text(encoding="utf-8"))

    def test_manifest_covers_all_packet_files(self):
        lines = (PKT / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
        listed = set()
        for line in lines:
            want, rel = line.split("  ", 1)
            p = PKT / rel
            self.assertTrue(p.is_file(), rel)
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), want, rel)
            listed.add(rel)
        actual = {
            p.relative_to(PKT).as_posix()
            for p in PKT.rglob("*")
            if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts
        }
        self.assertEqual(listed, actual)

    def test_verify_check_and_self_test(self):
        r = subprocess.run(
            [sys.executable, "-B", str(PKT / "verify.py"), "--check", "--self-test"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("CHECK OK", r.stdout)
        self.assertIn("SELF-TEST OK", r.stdout)

    def test_exact_match_unwind_and_prior_candidate(self):
        r0 = self.rec["records"][0]
        self.assertEqual((r0["address"], r0["end"], r0["length"]), ("0x581aab0", "0x581aca9", 505))
        self.assertEqual(r0["non_relocation_differences"], 0)
        self.assertEqual((r0["non_relocation_bytes"], r0["relocation_bytes"], r0["raw_equal_bytes"]), (477, 28, 484))
        self.assertEqual(r0["relocation_count"], 7)
        self.assertEqual(r0["predicted_relocations"] + r0["target_filled_relocations"], 7)
        self.assertTrue(self.rec["dual_clean_offline_rebuild_identical"])
        self.assertEqual(r0["unwind"]["result"], "equal")
        self.assertEqual(r0["unwind"]["record"], "4c33de680d6dde45")
        self.assertEqual((r0["unwind"]["fde_bytes"], r0["unwind"]["lsda_bytes"]), (80, 25))

        w, = self.shard["windows"]
        self.assertEqual((w["start"], w["end"], w["source"]["length"]), (0x581AAB0, 0x581ACA9, 505))
        self.assertEqual(w["source"]["body_sha256"], r0["rebuilt_sha256"])
        self.assertNotIn("unmatched", w["label"].lower())
        self.assertEqual(w["unwind"]["result"], "equal")
        self.assertEqual(w["unwind"]["record"], "4c33de680d6dde45")
        target = uc.load_target()
        self.assertTrue(ur.validate_unwind_record(w["unwind"], w["start"], target))

        # Prior 12-byte-diff candidate preserved verbatim
        prior = w["prior_candidate"]
        self.assertEqual(prior["source"]["path"], "research/work-items/RE-002-node115-p06-tokio-push-arc-string/bodies.bin")
        self.assertEqual(prior["source"]["body_sha256"], "900f3ba51e45c20195c8cd56ff12e685ada51813204d102584b1db8e81b2bb4c")
        self.assertIn("unmatched", prior["label"])
        self.assertTrue((PRIOR_PKT / "bodies.bin").is_file())

        # Index evidence_sha256 pins match
        idx = json.loads(INDEX.read_text(encoding="utf-8"))
        ev = idx["evidence_sha256"]
        self.assertEqual(
            ev["research/work-items/RE-002-i11389-tokio-push-581aab0-match/bodies.bin"],
            hashlib.sha256((PKT / "bodies.bin").read_bytes()).hexdigest(),
        )
        self.assertEqual(
            ev["research/work-items/RE-002-i11389-tokio-push-581aab0-match/records.json"],
            hashlib.sha256((PKT / "records.json").read_bytes()).hexdigest(),
        )

    def test_registered_once_no_overlap(self):
        rows = [
            (p.name, w["id"])
            for p in sorted((ROOT / "research/byte-windows").glob("*.json"))
            for w in json.loads(p.read_text(encoding="utf-8")).get("windows", [])
            if w.get("target") == "node115" and w["start"] < 0x581ACA9 and w["end"] > 0x581AAB0
        ]
        self.assertEqual(rows, [("dep-p06-tokio-push-arc-string.json", "node115-p06-tokio-push-arc-string-581aab0")])

    def test_committed_evidence_text_clean(self):
        touched = [
            "research/byte-windows/dep-p06-tokio-push-arc-string.json",
            "research/byte-windows.json",
            "research/work-items/RE-002-i11389-tokio-push-581aab0-match/MANIFEST.sha256",
            "research/work-items/RE-002-i11389-tokio-push-581aab0-match/README.md",
            "research/work-items/RE-002-i11389-tokio-push-581aab0-match/offline.log",
            "research/work-items/RE-002-i11389-tokio-push-581aab0-match/records.json",
        ]
        for rel in touched:
            name, why = ev_text.examine(rel)
            self.assertIsNone(why, f"{name}: {why}")


if __name__ == "__main__":
    unittest.main()
