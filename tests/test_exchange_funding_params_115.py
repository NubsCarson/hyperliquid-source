"""RE-010 #3919: offline verification of node #115 Exchange<A>::set_funding_params (3 twins, 7,488 B)."""
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3919-exchange-funding-params-115"
SHARD = ROOT / "research/byte-windows/re-010-i3919-exchange-funding-params-115.json"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
import unwind_registry as ur  # noqa: E402
import verify_packets as vp  # noqa: E402

_spec = spec_from_file_location("re010_funding_verify", PACKET / "verify.py")
mod = module_from_spec(_spec)
_spec.loader.exec_module(mod)


class TestExchangeFundingParams115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = mod.NodeImage(ROOT / mod.TARGET_REL)
        cls.bodies, cls.doc = mod.replay_committed(cls.image, PACKET)

    def test_committed_replay_and_unwind(self):
        self.assertEqual(len(self.bodies), 2496 * 3)
        self.assertEqual(len(self.doc["records"]), 3)
        expected_vas = [0x2C43530, 0x55A47F0, 0x55A51B0]
        expected_digests = ["3feea7a0edd0897f", "96fa67309b2aae0c", "96fa67309b2aae0c"]
        for rec, va, dig in zip(self.doc["records"], expected_vas, expected_digests):
            self.assertEqual(rec["start"], va)
            self.assertEqual(rec["end"], va + 2496)
            self.assertEqual(rec["comparison"]["equal_non_relocation_bytes"], 2312)
            self.assertEqual(rec["comparison"]["non_relocation_bytes"], 2312)
            self.assertTrue(rec["comparison"]["relocation_qualified"])
            self.assertEqual(len(rec["relocations"]), 46)
            self.assertEqual(rec["unwind"]["result"], "equal")
            self.assertEqual(rec["unwind"]["record"], dig)
            u_row = {
                k: rec["unwind"][k]
                for k in ("result", "record", "fde_bytes", "lsda_bytes", "evidence")
            }
            self.assertTrue(ur.validate_unwind_record(u_row, va, self.image.unwind_target))

    def test_replay_negative_controls(self):
        summary = mod.run_replay_controls(self.image, self.bodies, self.doc)
        self.assertEqual(summary["non_reloc_flips_rejected"], 2312 * 3)
        self.assertEqual(summary["cross_twin_swaps_rejected"], 6)

    def test_shard_registration_and_gates(self):
        reg_bytes = (ROOT / "research/byte-windows.json").read_bytes()
        self.assertTrue(reg_bytes.endswith(b"\n"))
        reg = bp.loads_evidence(reg_bytes)
        self.assertIn(mod.SHARD_REL, reg["shards"])
        for rel in (mod.SHARD_REL, f"{mod.PACKET_REL}/bodies.bin", f"{mod.PACKET_REL}/records.json"):
            self.assertEqual(reg["evidence_sha256"][rel], mod.sha256_bytes((ROOT / rel).read_bytes()))

        shard = bp.loads_evidence(SHARD.read_bytes())
        self.assertEqual(shard["schema_version"], 1)
        self.assertEqual(len(shard["windows"]), 3)
        for idx, win in enumerate(shard["windows"]):
            self.assertEqual(win["component"], "exchange")
            self.assertEqual(win["relocations"]["pointer"], ["records", idx, "relocations"])

        progress = json.loads((ROOT / "research/progress.json").read_text())
        self.assertFalse(progress["components"]["exchange"]["gates"]["identity"])

    def test_manifest_covers_all_packet_files_and_cargo_offline(self):
        manifest = PACKET / "MANIFEST.sha256"
        rows = vp.parse_manifest(manifest)
        pinned = set()
        for want, rel in rows:
            target = vp.resolved(ROOT, PACKET, rel)
            self.assertIsNotNone(target, rel)
            self.assertEqual(vp.digest(target), want, rel)
            pinned.add(target.resolve())
        actual_files = {
            p.resolve()
            for p in PACKET.rglob("*")
            if p.is_file()
            and p.name != "MANIFEST.sha256"
            and "__pycache__" not in p.parts
            and p.suffix != ".pyc"
        }
        self.assertEqual(pinned, actual_files)
        lock_text = (PACKET / "harness/Cargo.lock").read_text()
        self.assertNotIn("registry+", lock_text)


if __name__ == "__main__":
    unittest.main()
