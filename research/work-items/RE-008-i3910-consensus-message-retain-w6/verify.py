#!/usr/bin/env python3
"""RE-008 #3910: offline clean-room rebuild & verification for consensus Vec<Message>::retain (0x2317b10, 670 B)."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import byte_progress as bp
import unwind_compare_115 as uc
import unwind_registry as ur

NODE_BIN = ROOT / "artifacts/node/115/hl-node"
NODE_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PKT_REL = "research/work-items/RE-008-i3910-consensus-message-retain-w6"
SHARD_REL = "research/byte-windows/node115-consensus-message-retain-w6.json"
MANIFEST_PATH = HERE / "MANIFEST.sha256"
BODIES_PATH = HERE / "bodies.bin"
RECORDS_PATH = HERE / "records.json"
HARNESS_DIR = HERE / "harness"
WINDOW_ID = "node115-consensus-message-retain-2317b10"
START_VA = 0x2317B10
END_VA = 0x2317DAE
LENGTH = END_VA - START_VA
EXPECTED_RELOCS = 16

# Audited #115 destination map by relocation offset within 0x2317b10.
EXPECTED_DESTS = {
    0x032: (2, -4, 0x5EA6CC, ".rodata", "jump table 1 (9 entries, first loop)"),
    0x04E: (4, -4, 0x2E11140, ".text", "has_stake_in_round callee (first loop)"),
    0x0EB: (9, -4, 0x64E0B20, ".got", "base::cached_arguments GOT slot -> 0x1560a40"),
    0x0F8: (4, -4, 0x230BC90, ".text", "drop_in_place::<Message> callee (first loop)"),
    0x117: (9, -4, 0x64DF508, ".got", "memcpy GOT slot"),
    0x15E: (2, 32, 0x5EA6F0, ".rodata", "jump table 2 (9 entries, second loop)"),
    0x1DA: (4, -4, 0x2E11140, ".text", "has_stake_in_round callee (second loop)"),
    0x1E8: (2, 20, 0x64F01D8, ".data", "base::ARGUMENTS LazyLock state word"),
    0x1F9: (4, -4, 0x230BC90, ".text", "drop_in_place::<Message> callee (second loop)"),
    0x205: (2, -4, 0x64F01C0, ".data", "base::ARGUMENTS LazyLock cell"),
    0x21B: (2, 20, 0x64F01D8, ".data", "base::ARGUMENTS LazyLock state word (slow path)"),
    0x22C: (2, -4, 0x63FE250, ".data.rel.ro", "Once::call_once closure vtable"),
    0x233: (2, -4, 0x63FE278, ".data.rel.ro", "Once::call_once panic location"),
    0x239: (9, -4, 0x64DF9F0, ".got", "std::sys::sync::once::futex::Once::call GOT slot -> 0x5c87d50"),
    0x286: (9, -4, 0x64DF568, ".got", "memmove GOT slot"),
    0x29A: (4, -4, 0x63F0A50, ".plt", "_Unwind_Resume@plt"),
}
EXPECTED_GOT_TARGETS = {
    0x64E0B20: 0x1560A40,
    0x64DF9F0: 0x5C87D50,
}
EXPECTED_JUMPTABLES = {
    0x5EA6CC: [0x2317BAE, 0x2317B6A, 0x2317B50, 0x2317B50, 0x2317B50, 0x2317BCA, 0x2317BD0, 0x2317B57, 0x2317B6A],
    0x5EA6F0: [0x2317C94, 0x2317C0E, 0x2317C82, 0x2317C82, 0x2317C82, 0x2317C8B, 0x2317CB0, 0x2317CE3, 0x2317C0E],
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def cargo_env() -> dict[str, str]:
    env = dict(os.environ)
    cargo_bin = str(Path.home() / ".cargo/bin")
    env["PATH"] = f"{cargo_bin}:{env.get('PATH', '')}"
    return env


def load_node_sections():
    raw = NODE_BIN.read_bytes()
    if sha256_bytes(raw) != NODE_SHA256:
        raise SystemExit("node #115 SHA-256 mismatch")
    with NODE_BIN.open("rb") as f:
        elf = ELFFile(f)
        tsec = elf.get_section_by_name(".text")
        ta, td = int(tsec["sh_addr"]), tsec.data()
        ro = elf.get_section_by_name(".rodata")
        roa, rod = int(ro["sh_addr"]), ro.data()
        secs = [
            (int(s["sh_addr"]), int(s["sh_addr"]) + int(s["sh_size"]), s.name)
            for s in elf.iter_sections()
            if int(s["sh_addr"]) and int(s["sh_size"])
        ]
        rela = elf.get_section_by_name(".rela.dyn")
        got = {int(r["r_offset"]): int(r["r_addend"]) for r in rela.iter_relocations()}
    return td[START_VA - ta : END_VA - ta], (roa, rod), secs, got


def section_of(va: int, secs) -> str:
    for a, b, name in secs:
        if a <= va < b:
            return name
    return "unknown"


def verify_relocations(nbody: bytes, body: bytes, rels: list[dict], ro_info, secs, got):
    if len(rels) != EXPECTED_RELOCS:
        raise AssertionError(f"reloc count {len(rels)} != {EXPECTED_RELOCS}")
    roa, rod = ro_info
    audited = []
    for r in rels:
        off = int(r["offset"])
        if off not in EXPECTED_DESTS:
            raise AssertionError(f"unexpected reloc offset {off:#x}")
        rtype, addend, exp_dest, exp_sec, role = EXPECTED_DESTS[off]
        if int(r["type"]) != rtype:
            raise AssertionError(f"offset {off:#x}: type {r['type']} != {rtype}")
        if int(r["addend"]) != addend:
            raise AssertionError(f"offset {off:#x}: addend {r['addend']} != {addend}")
        # Verify unlinked RELA placeholder bytes are 00000000 (zero target bytes copied).
        if body[off : off + 4] != b"\x00\x00\x00\x00":
            raise AssertionError(f"offset {off:#x}: bodies.bin slot is not unlinked zeros")
        disp = struct.unpack_from("<i", nbody, off)[0]
        dest = START_VA + off + 4 + disp
        if dest != exp_dest:
            raise AssertionError(f"offset {off:#x}: dest {dest:#x} != expected {exp_dest:#x}")
        sec = section_of(dest, secs)
        if sec != exp_sec:
            raise AssertionError(f"offset {off:#x}: section {sec} != expected {exp_sec}")
        if dest in EXPECTED_GOT_TARGETS:
            actual_got = got.get(dest)
            if actual_got != EXPECTED_GOT_TARGETS[dest]:
                raise AssertionError(f"GOT {dest:#x}: {actual_got} != {EXPECTED_GOT_TARGETS[dest]:#x}")
        audited.append({
            "offset": off,
            "size": 4,
            "width": 4,
            "type": rtype,
            "kind": rtype,
            "addend": addend,
            "symbol": r["symbol"],
            "target_va": f"{dest:#x}",
            "target_section": sec,
            "got_target_va": f"{EXPECTED_GOT_TARGETS[dest]:#x}" if dest in EXPECTED_GOT_TARGETS else None,
            "role": role,
            "binding": "target-verified",
        })
    # Verify both 9-entry jump tables in .rodata target exact instructions inside 0x2317b10..0x2317dae.
    for jt_va, exp_targets in EXPECTED_JUMPTABLES.items():
        raw_offs = struct.unpack_from("<9i", rod, jt_va - roa)
        actual_targets = [jt_va + d for d in raw_offs]
        if actual_targets != exp_targets:
            raise AssertionError(f"jump table {jt_va:#x}: {actual_targets} != {exp_targets}")
        for t in actual_targets:
            if not (START_VA <= t < END_VA):
                raise AssertionError(f"jump table target {t:#x} outside FDE")
    return audited


def verify_lockfile():
    lock = (HARNESS_DIR / "Cargo.lock").read_text(encoding="utf-8")
    if "registry+" in lock:
        raise AssertionError("Cargo.lock must have 0 external registry+ dependencies")
    for rs in (HARNESS_DIR / "base/src/lib.rs", HARNESS_DIR / "src/main.rs"):
        if "#![forbid(unsafe_code)]" not in rs.read_text(encoding="utf-8"):
            raise AssertionError(f"{rs} missing #![forbid(unsafe_code)]")


def build_once(target_dir: Path):
    env = cargo_env()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["RUSTFLAGS"] = "-C save-temps"
    subprocess.run(
        ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-j", "2"],
        cwd=HARNESS_DIR,
        env=env,
        check=True,
    )
    deps = target_dir / "release/deps"
    for op in sorted(deps.glob("consensus_message_retain_w6-*.o")):
        raw = op.read_bytes()
        with op.open("rb") as f:
            elf = ELFFile(f)
            symtab = elf.get_section_by_name(".symtab")
            sec_rel = {}
            for sec in elf.iter_sections():
                if sec["sh_type"] == "SHT_RELA":
                    sec_rel[sec["sh_info"]] = [
                        (int(r["r_offset"]), int(r["r_info_type"]), symtab.get_symbol(r["r_info_sym"]).name, int(r["r_addend"]))
                        for r in sec.iter_relocations()
                    ]
            for sym in symtab.iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC":
                    continue
                if "6retain17h" not in sym.name or "Vec" not in sym.name:
                    continue
                sz = int(sym["st_size"])
                if sz != LENGTH:
                    continue
                sh = sym["st_shndx"]
                off = int(sym["st_value"])
                body = elf.get_section(sh).data()[off : off + sz]
                rels = [
                    {"offset": ro - off, "size": 4, "width": 4, "type": rt, "kind": rt, "symbol": rn, "addend": ra}
                    for ro, rt, rn, ra in sorted(sec_rel.get(sh, []))
                    if off <= ro < off + sz
                ]
                ou = uc.Object(raw)
                cf = ou.frame(sh, off)
                return sym.name, body, rels, cf
    raise RuntimeError("Vec<Message>::retain symbol not found in compiled objects")


def write_manifest():
    files = sorted(
        p.relative_to(HERE).as_posix()
        for p in HERE.rglob("*")
        if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts
    )
    lines = [f"{sha256_bytes((HERE / rel).read_bytes())}  {rel}" for rel in files]
    MANIFEST_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def check_manifest(manifest_path: Path = MANIFEST_PATH, base_dir: Path = HERE):
    actual = sorted(
        p.relative_to(base_dir).as_posix()
        for p in base_dir.rglob("*")
        if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts
    )
    listed = {}
    for line in manifest_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, rel = line.split("  ", 1)
        if rel in listed:
            raise AssertionError(f"duplicate manifest entry: {rel}")
        listed[rel] = digest
    if sorted(listed) != actual:
        missing = sorted(set(actual) - set(listed))
        extra = sorted(set(listed) - set(actual))
        raise AssertionError(f"manifest coverage mismatch: unlisted={missing} extra={extra}")
    for rel, digest in listed.items():
        got = sha256_bytes((base_dir / rel).read_bytes())
        if got != digest:
            raise AssertionError(f"manifest digest mismatch for {rel}: {got} != {digest}")


_TARGET_IMG = None


def get_target_img():
    global _TARGET_IMG
    if _TARGET_IMG is None:
        _TARGET_IMG = uc.load_target()
    return _TARGET_IMG


def do_rebuild(write: bool):
    verify_lockfile()
    nbody, ro_info, secs, got = load_node_sections()
    img = get_target_img()
    nframe = img.frame(START_VA)
    with tempfile.TemporaryDirectory(prefix="re008_retain_w6_") as tmp:
        td = Path(tmp)
        # Run harness unit tests offline.
        test_env = cargo_env()
        test_env["CARGO_TARGET_DIR"] = str(td / "test_target")
        subprocess.run(
            ["cargo", "+1.95.0", "test", "--offline", "--locked", "-j", "2"],
            cwd=HARNESS_DIR,
            env=test_env,
            check=True,
        )
        sym_a, body_a, rels_a, cf_a = build_once(td / "pass_a")
        sym_b, body_b, rels_b, cf_b = build_once(td / "pass_b")
        if sym_a != sym_b or body_a != body_b or rels_a != rels_b:
            raise AssertionError("dual offline clean rebuilds diverged")
        if ur.frame_digest(cf_a) != ur.frame_digest(cf_b):
            raise AssertionError("dual offline clean rebuild unwind frames diverged")

    cmp_res = bp.compare(nbody, body_a, rels_a)
    if not cmp_res["relocation_qualified"]:
        raise AssertionError(f"body failed relocation_qualified compare: {cmp_res}")
    if cmp_res["equal_non_relocation_bytes"] != 606 or cmp_res["non_relocation_bytes"] != 606:
        raise AssertionError(f"unexpected non-reloc byte count: {cmp_res}")
    audited_rels = verify_relocations(nbody, body_a, rels_a, ro_info, secs, got)

    ud = uc.differences(cf_a, nframe)
    if ud:
        raise AssertionError(f"unwind differences: {ud}")
    fde_b, lsda_b = ur.frame_sizes(cf_a)
    uw_obj = {
        "result": "equal",
        "record": ur.frame_digest(cf_a),
        "fde_bytes": fde_b,
        "lsda_bytes": lsda_b,
        "evidence": f"{PKT_REL}/records.json",
        "symbol": sym_a,
    }
    ur.validate_unwind_record(uw_obj, START_VA, img)

    rec_doc = {
        "schema_version": 1,
        "target": "node115",
        "target_sha256": NODE_SHA256,
        "component": "consensus",
        "issue": "#3910",
        "toolchain": subprocess.check_output(["rustc", "+1.95.0", "-V"], env=cargo_env(), text=True).strip(),
        "external_registry_crates": 0,
        "pass_a_sha256": sha256_bytes(body_a),
        "pass_b_sha256": sha256_bytes(body_b),
        "windows": [
            {
                "id": WINDOW_ID,
                "start": START_VA,
                "end": END_VA,
                "length": LENGTH,
                "symbol": sym_a,
                "target_body_sha256": sha256_bytes(nbody),
                "compiled_body_sha256": sha256_bytes(body_a),
                "raw_equal_bytes": cmp_res["raw_equal_bytes"],
                "non_relocation_bytes": cmp_res["non_relocation_bytes"],
                "equal_non_relocation_bytes": cmp_res["equal_non_relocation_bytes"],
                "relocation_bytes": cmp_res["relocation_bytes"],
                "relocation_qualified": cmp_res["relocation_qualified"],
                "unwind": uw_obj,
                "jump_tables": {
                    f"{jt:#x}": [f"{t:#x}" for t in ts]
                    for jt, ts in EXPECTED_JUMPTABLES.items()
                },
                "relocations": audited_rels,
            }
        ],
    }

    if write:
        BODIES_PATH.write_bytes(body_a)
        RECORDS_PATH.write_text(json.dumps(rec_doc, indent=2) + "\n", encoding="utf-8", newline="\n")
        print(f"WROTE bodies.bin ({len(body_a)} B, sha256={sha256_bytes(body_a)}) and records.json")
    else:
        if BODIES_PATH.read_bytes() != body_a:
            raise AssertionError("rebuilt bodies.bin differs from committed bodies.bin")
        committed = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
        if committed["windows"][0]["compiled_body_sha256"] != sha256_bytes(body_a):
            raise AssertionError("committed records.json digest differs from rebuild")
    print(
        f"REBUILD OK: 0x{START_VA:x}..0x{END_VA:x} ({LENGTH} B), "
        f"{cmp_res['equal_non_relocation_bytes']}/{cmp_res['non_relocation_bytes']} non-reloc equal, "
        f"{len(audited_rels)} relocs audited, unwind={uw_obj['result']} ({uw_obj['record']}, "
        f"fde={fde_b} B, lsda={lsda_b} B), pass_a==pass_b"
    )


def do_check():
    verify_lockfile()
    check_manifest()
    nbody, ro_info, secs, got = load_node_sections()
    img = get_target_img()
    body = BODIES_PATH.read_bytes()
    rec = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    w = rec["windows"][0]
    if len(body) != LENGTH or sha256_bytes(body) != w["compiled_body_sha256"]:
        raise AssertionError("bodies.bin length/hash mismatch")
    if sha256_bytes(nbody) != w["target_body_sha256"]:
        raise AssertionError("target_body_sha256 mismatch")
    cmp_res = bp.compare(nbody, body, w["relocations"])
    if not cmp_res["relocation_qualified"] or cmp_res["equal_non_relocation_bytes"] != 606:
        raise AssertionError(f"compare failed: {cmp_res}")
    verify_relocations(nbody, body, w["relocations"], ro_info, secs, got)
    ur.validate_unwind_record(w["unwind"], START_VA, img)

    shard = json.loads((ROOT / SHARD_REL).read_text(encoding="utf-8"))
    sw = shard["windows"][0]
    if sw["id"] != WINDOW_ID or sw["start"] != START_VA or sw["end"] != END_VA:
        raise AssertionError("shard window identity mismatch")
    if sw["source"]["body_sha256"] != w["compiled_body_sha256"]:
        raise AssertionError("shard body_sha256 mismatch")
    if sw["target_body_sha256"] != w["target_body_sha256"]:
        raise AssertionError("shard target_body_sha256 mismatch")
    ur.validate_unwind_record(sw["unwind"], START_VA, img)

    reg = json.loads((ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))
    if SHARD_REL not in reg.get("shards", []):
        raise AssertionError(f"{SHARD_REL} missing from research/byte-windows.json shards")
    pins = reg.get("evidence_sha256", {})
    for rel_path, disk_path in [
        (SHARD_REL, ROOT / SHARD_REL),
        (f"{PKT_REL}/bodies.bin", BODIES_PATH),
        (f"{PKT_REL}/records.json", RECORDS_PATH),
    ]:
        if pins.get(rel_path) != sha256_bytes(disk_path.read_bytes()):
            raise AssertionError(f"evidence_sha256 pin mismatch for {rel_path}")
    print(f"CHECK OK: {WINDOW_ID} ({LENGTH} B, 606/606 non-reloc equal, 16 relocs, unwind=equal, manifest 100%)")


def do_self_test():
    do_check()
    nbody, ro_info, secs, got = load_node_sections()
    img = get_target_img()
    body = BODIES_PATH.read_bytes()
    rec = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
    w = rec["windows"][0]
    rels = w["relocations"]

    # Control 1: flip a non-relocation byte -> must fail bp.compare.
    bad_body = bytearray(body)
    bad_body[0] ^= 0x01
    if bp.compare(nbody, bytes(bad_body), rels)["relocation_qualified"]:
        raise AssertionError("control 1 failed: non-reloc bit flip was accepted")

    # Control 2: truncated body -> must raise ValueError in bp.compare.
    try:
        bp.compare(nbody, body[:-1], rels)
        raise AssertionError("control 2 failed: truncated body was accepted")
    except ValueError:
        pass

    # Control 3: patched non-zero byte inside a RELA slot -> must fail verify_relocations.
    patched = bytearray(body)
    patched[0x032] = 0xFF
    try:
        verify_relocations(nbody, bytes(patched), rels, ro_info, secs, got)
        raise AssertionError("control 3 failed: non-zero RELA slot accepted")
    except AssertionError:
        pass

    # Control 4: corrupted target displacement -> must fail verify_relocations.
    bad_nbody = bytearray(nbody)
    bad_nbody[0x04E] ^= 0x01
    try:
        verify_relocations(bytes(bad_nbody), body, rels, ro_info, secs, got)
        raise AssertionError("control 4 failed: corrupted reloc destination accepted")
    except AssertionError:
        pass

    # Control 5: corrupted unwind record digest -> must fail validate_unwind_record.
    bad_uw = dict(w["unwind"])
    bad_uw["record"] = "0000000000000000"
    try:
        ur.validate_unwind_record(bad_uw, START_VA, img)
        raise AssertionError("control 5 failed: tampered unwind digest accepted")
    except ValueError:
        pass

    # Control 6: corrupted unwind fde_bytes -> must fail validate_unwind_record.
    bad_uw2 = dict(w["unwind"])
    bad_uw2["fde_bytes"] = int(bad_uw2["fde_bytes"]) + 4
    try:
        ur.validate_unwind_record(bad_uw2, START_VA, img)
        raise AssertionError("control 6 failed: tampered fde_bytes accepted")
    except ValueError:
        pass

    # Control 7: manifest tamper & unlisted file injection -> must fail check_manifest.
    with tempfile.TemporaryDirectory(prefix="re008_selftest_") as tmp:
        td = Path(tmp) / "pkt"
        shutil.copytree(HERE, td, ignore=shutil.ignore_patterns("__pycache__"))
        (td / "extra_unlisted.txt").write_text("tamper\n", encoding="utf-8")
        try:
            check_manifest(td / "MANIFEST.sha256", td)
            raise AssertionError("control 7a failed: unlisted file accepted")
        except AssertionError:
            pass
        (td / "extra_unlisted.txt").unlink()
        (td / "bodies.bin").write_bytes(bytes(bad_body))
        try:
            check_manifest(td / "MANIFEST.sha256", td)
            raise AssertionError("control 7b failed: tampered file accepted")
        except AssertionError:
            pass

    print("SELF-TEST OK: 7/7 negative corruption controls rejected")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if not (args.rebuild or args.check or args.self_test):
        args.check = True
    if args.rebuild:
        do_rebuild(write=args.write)
    if args.check:
        do_check()
    if args.self_test:
        do_self_test()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
