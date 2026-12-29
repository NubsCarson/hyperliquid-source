"""Regression tests for RE-008 #3910 consensus Vec<Message>::retain (0x2317b10, 670 B)."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-008-i3910-consensus-message-retain-w6"
SHARD = ROOT / "research/byte-windows/node115-consensus-message-retain-w6.json"
REG = ROOT / "research/byte-windows.json"
sys.path.insert(0, str(ROOT / "tools"))

import byte_progress as bp
import unwind_compare_115 as uc
import unwind_registry as ur


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ConsensusMessageRetainW6Test(unittest.TestCase):
    def test_zero_registry_deps_and_forbid_unsafe(self) -> None:
        lock = (PKT / "harness/Cargo.lock").read_text(encoding="utf-8")
        self.assertNotIn("registry+", lock)
        for rel in ("harness/base/src/lib.rs", "harness/src/main.rs"):
            self.assertIn("#![forbid(unsafe_code)]", (PKT / rel).read_text(encoding="utf-8"))

    def test_manifest_covers_all_packet_files(self) -> None:
        actual = sorted(
            p.relative_to(PKT).as_posix()
            for p in PKT.rglob("*")
            if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts
        )
        listed = {}
        for line in (PKT / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
            if line.strip():
                digest, rel = line.split("  ", 1)
                listed[rel] = digest
        self.assertEqual(sorted(listed), actual)
        for rel, digest in listed.items():
            self.assertEqual(sha256_file(PKT / rel), digest, rel)

    def test_shard_registry_and_unwind_integrity(self) -> None:
        rec = json.loads((PKT / "records.json").read_text(encoding="utf-8"))
        w = rec["windows"][0]
        shard = json.loads(SHARD.read_text(encoding="utf-8"))
        self.assertEqual(len(shard["windows"]), 1)
        sw = shard["windows"][0]
        self.assertEqual(sw["id"], "node115-consensus-message-retain-2317b10")
        self.assertEqual(sw["component"], "consensus")
        self.assertNotIn("dependency", sw)
        self.assertEqual(sw["start"], 0x2317B10)
        self.assertEqual(sw["end"], 0x2317DAE)
        self.assertEqual(sw["source"]["body_sha256"], sha256_file(PKT / "bodies.bin"))

        reg = json.loads(REG.read_text(encoding="utf-8"))
        self.assertNotIn("window_files", reg)
        self.assertIn("research/byte-windows/node115-consensus-message-retain-w6.json", reg["shards"])
        self.assertEqual(reg["evidence_sha256"]["research/byte-windows/node115-consensus-message-retain-w6.json"], sha256_file(SHARD))
        self.assertEqual(reg["evidence_sha256"]["research/work-items/RE-008-i3910-consensus-message-retain-w6/bodies.bin"], sha256_file(PKT / "bodies.bin"))
        self.assertEqual(reg["evidence_sha256"]["research/work-items/RE-008-i3910-consensus-message-retain-w6/records.json"], sha256_file(PKT / "records.json"))

        img = uc.load_target()
        self.assertTrue(ur.validate_unwind_record(w["unwind"], 0x2317B10, img))
        self.assertTrue(ur.validate_unwind_record(sw["unwind"], 0x2317B10, img))
        self.assertEqual(sw["unwind"]["result"], "equal")

    def test_verify_check_and_self_test(self) -> None:
        res = subprocess.run(
            [sys.executable, str(PKT / "verify.py"), "--check", "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("CHECK OK:", res.stdout)
        self.assertIn("SELF-TEST OK:", res.stdout)


if __name__ == "__main__":
    unittest.main()
