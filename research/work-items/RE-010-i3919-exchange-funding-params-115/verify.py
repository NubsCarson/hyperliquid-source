#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline verifier for node #115 `Exchange<A>::set_funding_params` (3 twins, 7,488 B).

Pure Python stdlib + repository tools (`byte_progress`, `elf_index`,
`unwind_compare_115`, `unwind_registry`). Never executes `hl-node` or any
rebuilt binary; compiles offline with `cargo +1.95.0 rustc --offline --locked`.
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import struct
import subprocess
import sys
import tempfile

PACKET_DIR = Path(__file__).resolve().parent
ROOT = PACKET_DIR.parents[2]
HARNESS_DIR = PACKET_DIR / "harness"
SHARD_REL = "research/byte-windows/re-010-i3919-exchange-funding-params-115.json"
REGISTRY_REL = "research/byte-windows.json"
PACKET_REL = "research/work-items/RE-010-i3919-exchange-funding-params-115"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TRIPLE = "x86_64-unknown-linux-gnu"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
from elf_index import sections as elf_sections  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry as ur  # noqa: E402

EXTENT = 2496
EXPECTED_NON_RELOC_BYTES = 2312
EXPECTED_RELOC_COUNT = 46
EXPECTED_HI = (10.0, 0.01, 0.01)
EXPECTED_LO = (0.0, -0.01, 0.0)
EXPECTED_LENS = (10, 13, 5)
EXPECTED_NAMES = (b"multiplier", b"interest rate", b"clamp")
EXPECTED_FMT_TEMPLATE = b"\x10Invalid funding \xc0\x00"
EXPECTED_UNWRAP_MSG = b"called `Result::unwrap()` on an `Err` value"
EXPECTED_PANIC_FILE = b"l1/src/dex_registry/perp_dex.rs"
EXPECTED_PANIC_LINE = 34
EXPECTED_PANIC_COL = 33
EXPECTED_VTABLE_VA = 0x6484140
EXPECTED_VTABLE_DROP_VA = 0x42320D0
EXPECTED_VTABLE_DEBUG_FMT_VA = 0x46EF6D0
EXPECTED_VTABLE_SIZE = 0x70
EXPECTED_VTABLE_ALIGN = 0x10
EXPECTED_PANIC_LOC_VA = 0x6483E20
EXPECTED_PANIC_FILE_VA = 0x433BB6
EXPECTED_ABS_NAME_TABLE_VA = 0x64AB928
EXPECTED_ABS_NAME_PTRS = (0x929ECE, 0x929ED8, 0x929EE5)
EXPECTED_REL_NAME_TABLE_VA = 0x60F988
EXPECTED_REL_NAME_OFFS = (-0x16D4, -0x16CA, -0x16BD)

# GOT slot VA -> expected .rela.dyn R_X86_64_RELATIVE target VA on node #115.
GOT_SLOTS = {
    0x64E4E60: (0x43099F0, "parse_decimal"),
    0x64E4E68: (0x5C44B40, "decimal_to_f64"),
    0x64E6590: (0x43BBBF0, "rawvec_grow_one"),
    0x64DF4A0: (0x635DE30, "sdallocx"),
    0x64DF6E8: (0x141E3A0, "format_inner"),
    0x64DF6A0: (0x1680C30, "unwrap_failed"),
    0x64DF4C0: (0x1680CAB, "panic_in_cleanup"),
}


def _build_reloc_specs(sim1, *, dying_next, hi_tbl, lo_tbl, coin_to_perp, vecdeque_drop,
                       name_ptr_tbl, name_len_tbl, str_display_fmt, insert_full, drop_intoiter):
    # Offsets differ only in [12..21] because sim1 uses a 32-bit PC-relative switch table
    # (15 bytes at +4db..+4f3) while sim2/live share a 64-bit .data.rel.ro pointer table
    # (17 bytes at +4db..+4f5); LLVM block alignment absorbs the 2-byte delta before +640.
    mid = (
        [
            (1246, "lea_rip", "name_ptr_table", name_ptr_tbl, None),
            (1260, "lea_rip", "name_len_table", name_len_tbl, None),
            (1300, "lea_rip", "str_display_fmt", str_display_fmt, None),
            (1312, "lea_rip", "fmt_template", 0x431A81, None),
            (1331, "call_got", "format_inner", 0x141E3A0, 0x64DF6E8),
            (1425, "call_got", "sdallocx", 0x635DE30, 0x64DF4A0),
            (1449, "call_got", "sdallocx", 0x635DE30, 0x64DF4A0),
            (1472, "call_rel32", "vecdeque_drop", vecdeque_drop, None),
            (1513, "call_got", "sdallocx", 0x635DE30, 0x64DF4A0),
            (1536, "call_rel32", "dying_next", dying_next, None),
        ]
        if sim1
        else [
            (1249, "lea_rip", "name_ptr_table", name_ptr_tbl, None),
            (1261, "lea_rip", "name_len_table", name_len_tbl, None),
            (1302, "lea_rip", "str_display_fmt", str_display_fmt, None),
            (1314, "lea_rip", "fmt_template", 0x431A81, None),
            (1333, "call_got", "format_inner", 0x141E3A0, 0x64DF6E8),
            (1427, "call_got", "sdallocx", 0x635DE30, 0x64DF4A0),
            (1451, "call_got", "sdallocx", 0x635DE30, 0x64DF4A0),
            (1474, "call_rel32", "vecdeque_drop", vecdeque_drop, None),
            (1515, "call_got", "sdallocx", 0x635DE30, 0x64DF4A0),
            (1538, "call_rel32", "dying_next", dying_next, None),
        ]
    )
    return [
        (380, "call_rel32", "dying_next", dying_next, None),
        (567, "call_got", "parse_decimal", 0x43099F0, 0x64E4E60),
        (634, "call_got", "decimal_to_f64", 0x5C44B40, 0x64E4E68),
        (665, "call_rel32", "drop_l1error", 0x42320D0, None),
        (672, "lea_rip", "hi_f64_table", hi_tbl, None),
        (700, "lea_rip", "lo_f64_table", lo_tbl, None),
        (735, "call_rel32", "coin_to_perp", coin_to_perp, None),
        (779, "call_got", "rawvec_grow_one", 0x43BBBF0, 0x64E6590),
        (839, "call_got", "sdallocx", 0x635DE30, 0x64DF4A0),
        (867, "call_got", "sdallocx", 0x635DE30, 0x64DF4A0),
        (899, "call_rel32", "vecdeque_drop", vecdeque_drop, None),
        (940, "call_got", "sdallocx", 0x635DE30, 0x64DF4A0),
        *mid,
        (1603, "call_got", "sdallocx", 0x635DE30, 0x64DF4A0),
        (1638, "call_got", "sdallocx", 0x635DE30, 0x64DF4A0),
        (1649, "call_rel32", "dying_next", dying_next, None),
        (1690, "call_got", "sdallocx", 0x635DE30, 0x64DF4A0),
        (1833, "call_rel32", "dying_next", dying_next, None),
        (1907, "call_got", "sdallocx", 0x635DE30, 0x64DF4A0),
        (1942, "call_got", "sdallocx", 0x635DE30, 0x64DF4A0),
        (1953, "call_rel32", "dying_next", dying_next, None),
        (2122, "call_rel32", "drop_l1error", 0x42320D0, None),
        (2154, "call_rel32", "insert_full", insert_full, None),
        (2195, "call_got", "sdallocx", 0x635DE30, 0x64DF4A0),
        (2237, "lea_rip", "unwrap_msg", 0x7C95FA, None),
        (2244, "lea_rip", "l1error_debug_vtable", EXPECTED_VTABLE_VA, None),
        (2251, "lea_rip", "panic_location", EXPECTED_PANIC_LOC_VA, None),
        (2267, "call_got", "unwrap_failed", 0x1680C30, 0x64DF6A0),
        (2317, "call_got", "sdallocx", 0x635DE30, 0x64DF4A0),
        (2341, "call_rel32", "drop_l1error", 0x42320D0, None),
        (2349, "call_got", "panic_in_cleanup", 0x1680CAB, 0x64DF4C0),
        (2394, "call_got", "sdallocx", 0x635DE30, 0x64DF4A0),
        (2418, "call_got", "sdallocx", 0x635DE30, 0x64DF4A0),
        (2431, "call_rel32", "drop_l1map_intoiter", drop_intoiter, None),
        (2478, "call_got", "sdallocx", 0x635DE30, 0x64DF4A0),
        (2486, "call_rel32", "unwind_resume", 0x63F0A50, None),
        (2492, "call_got", "panic_in_cleanup", 0x1680CAB, 0x64DF4C0),
    ]


TWIN_SPECS = [
    {
        "id": "node115-exchange-set-funding-params-2c43530",
        "key": "sim1",
        "profile": "sim_only",
        "aux_type": "SimAux",
        "start": 0x2C43530,
        "end": 0x2C43EF0,
        "source_offset": 0,
        "perp_dexs_offset": 0x3AC0,
        "name_table_kind": "rel32_rodata",
        "hi_table_va": 0x60F958,
        "lo_table_va": 0x60F970,
        "name_table_va": EXPECTED_REL_NAME_TABLE_VA,
        "len_table_va": 0x60F998,
        "unwind_digest": "3feea7a0edd0897f",
        "fde_bytes": 84,
        "lsda_bytes": 93,
        "lsda_sites": 14,
        "caller_va": 0x2C47660,
        "caller_fde_range": 23689,
        "caller_sites": [
            (0x2C48D1D, "InterestRate", bytes.fromhex("ba01000000")),
            (0x2C498DD, "Clamp", bytes.fromhex("ba02000000")),
            (0x2C49A59, "Multiplier", bytes.fromhex("31d2")),
        ],
        "label": (
            "Exchange<SimAux>::set_funding_params (perp_dexs +0x3ac0, 32-bit PC-relative "
            "switch table, caller 0x2c47660) (0x2c43530)"
        ),
        "reloc_specs": _build_reloc_specs(
            True,
            dying_next=0x2440700,
            hi_tbl=0x60F958,
            lo_tbl=0x60F970,
            coin_to_perp=0x2C4FAF0,
            vecdeque_drop=0x24FA670,
            name_ptr_tbl=EXPECTED_REL_NAME_TABLE_VA,
            name_len_tbl=0x60F998,
            str_display_fmt=0x24A7C50,
            insert_full=0x2B6D730,
            drop_intoiter=0x2C924F0,
        ),
    },
    {
        "id": "node115-exchange-set-funding-params-55a47f0",
        "key": "sim2",
        "profile": "sim_live",
        "aux_type": "SimAux",
        "start": 0x55A47F0,
        "end": 0x55A51B0,
        "source_offset": 2496,
        "perp_dexs_offset": 0x3AC0,
        "name_table_kind": "abs64_relro",
        "hi_table_va": 0x92B3E0,
        "lo_table_va": 0x92B3F8,
        "name_table_va": EXPECTED_ABS_NAME_TABLE_VA,
        "len_table_va": 0x92B410,
        "unwind_digest": "96fa67309b2aae0c",
        "fde_bytes": 84,
        "lsda_bytes": 93,
        "lsda_sites": 14,
        "caller_va": 0x55B2720,
        "caller_fde_range": 23803,
        "caller_sites": [
            (0x55B3DDD, "InterestRate", bytes.fromhex("ba01000000")),
            (0x55B499D, "Clamp", bytes.fromhex("ba02000000")),
            (0x55B4B19, "Multiplier", bytes.fromhex("31d2")),
        ],
        "label": (
            "Exchange<SimAux>::set_funding_params (perp_dexs +0x3ac0, shared 64-bit "
            ".data.rel.ro switch table, caller 0x55b2720) (0x55a47f0)"
        ),
        "reloc_specs": _build_reloc_specs(
            False,
            dying_next=0x51E0320,
            hi_tbl=0x92B3E0,
            lo_tbl=0x92B3F8,
            coin_to_perp=0x55BD190,
            vecdeque_drop=0x585C2E0,
            name_ptr_tbl=EXPECTED_ABS_NAME_TABLE_VA,
            name_len_tbl=0x92B410,
            str_display_fmt=0x5616320,
            insert_full=0x4EF2750,
            drop_intoiter=0x562D060,
        ),
    },
    {
        "id": "node115-exchange-set-funding-params-55a51b0",
        "key": "live",
        "profile": "sim_live",
        "aux_type": "LiveAux",
        "start": 0x55A51B0,
        "end": 0x55A5B70,
        "source_offset": 4992,
        "perp_dexs_offset": 0x4630,
        "name_table_kind": "abs64_relro",
        "hi_table_va": 0x92B3E0,
        "lo_table_va": 0x92B3F8,
        "name_table_va": EXPECTED_ABS_NAME_TABLE_VA,
        "len_table_va": 0x92B410,
        "unwind_digest": "96fa67309b2aae0c",
        "fde_bytes": 84,
        "lsda_bytes": 93,
        "lsda_sites": 14,
        "caller_va": 0x55ACA20,
        "caller_fde_range": 23803,
        "caller_sites": [
            (0x55AE0DD, "InterestRate", bytes.fromhex("ba01000000")),
            (0x55AEC9D, "Clamp", bytes.fromhex("ba02000000")),
            (0x55AEE19, "Multiplier", bytes.fromhex("31d2")),
        ],
        "label": (
            "Exchange<LiveAux>::set_funding_params (perp_dexs +0x4630, shared 64-bit "
            ".data.rel.ro switch table, caller 0x55aca20) (0x55a51b0)"
        ),
        "reloc_specs": _build_reloc_specs(
            False,
            dying_next=0x51E0320,
            hi_tbl=0x92B3E0,
            lo_tbl=0x92B3F8,
            coin_to_perp=0x55BD370,
            vecdeque_drop=0x585C2E0,
            name_ptr_tbl=EXPECTED_ABS_NAME_TABLE_VA,
            name_len_tbl=0x92B410,
            str_display_fmt=0x5616320,
            insert_full=0x4EF2750,
            drop_intoiter=0x562D060,
        ),
    },
]

ROLE_SYM_PATTERNS = {
    "dying_next": re.compile(r"dying_next"),
    "parse_decimal": re.compile(r"parse_decimal"),
    "decimal_to_f64": re.compile(r"decimal_to_f64"),
    "drop_l1error": re.compile(r"drop_in_place.*L1Error"),
    "coin_to_perp": re.compile(r"coin_to_perp"),
    "rawvec_grow_one": re.compile(r"RawVec.*grow_one"),
    "sdallocx": re.compile(r"^_rjem_sdallocx$"),
    "vecdeque_drop": re.compile(r"VecDeque.*drop|drop_in_place.*VecDeque"),
    "str_display_fmt": re.compile(r"Display.*fmt"),
    "format_inner": re.compile(r"format_inner"),
    "insert_full": re.compile(r"insert_full"),
    "unwrap_failed": re.compile(r"unwrap_failed"),
    "panic_in_cleanup": re.compile(r"panic_in_cleanup"),
    "drop_l1map_intoiter": re.compile(r"drop_in_place.*L1MapIntoIter"),
    "unwind_resume": re.compile(r"^_Unwind_Resume$"),
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class NodeImage:
    """Authenticated read-only ELF64 view of Linux x86-64 node #115."""

    def __init__(self, path: Path):
        raw = path.read_bytes()
        if raw.startswith(b"version https://git-lfs.github.com/spec/v1"):
            raise ValueError("Node #115 artifact is a Git LFS pointer stub, not the ELF binary")
        actual = sha256_bytes(raw)
        if actual != TARGET_SHA256:
            raise ValueError(f"Node #115 SHA-256 mismatch: {actual} != {TARGET_SHA256}")
        if raw[:4] != b"\x7fELF" or raw[4] != 2 or raw[5] != 1:
            raise ValueError("Node #115 is not a little-endian ELF64 image")
        self.raw = raw
        self.sha256 = actual
        self.sections = elf_sections(raw)
        text_secs = [s for s in self.sections if s["name"] == ".text"]
        if len(text_secs) != 1:
            raise ValueError("Expected unique .text section in node #115")
        self.text = text_secs[0]
        # PT_LOAD segments for VA->file-offset translation
        e_phoff = struct.unpack_from("<Q", raw, 32)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", raw, 54)
        self.loads = []
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            p_type, _p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_align = (
                struct.unpack_from("<IIQQQQQQ", raw, off)
            )
            if p_type == 1:
                self.loads.append((p_vaddr, p_offset, p_filesz))
        # .rela.dyn map: r_offset -> (r_type, r_addend)
        rela_secs = [s for s in self.sections if s["name"] == ".rela.dyn" and s["type"] == 4]
        if len(rela_secs) != 1 or rela_secs[0]["size"] % 24 != 0:
            raise ValueError("Expected well-formed .rela.dyn in node #115")
        self.rela_dyn = {}
        r_off, r_sz = rela_secs[0]["offset"], rela_secs[0]["size"]
        for pos in range(r_off, r_off + r_sz, 24):
            slot, info, addend = struct.unpack_from("<QQq", raw, pos)
            self.rela_dyn[slot] = (info & 0xFFFFFFFF, addend)
        self.unwind_target = uc.load_target()

    def read_va(self, va: int, size: int) -> bytes:
        for vaddr, foff, filesz in self.loads:
            if vaddr <= va and va + size <= vaddr + filesz:
                start = foff + (va - vaddr)
                return self.raw[start : start + size]
        raise ValueError(f"VA range {va:#x}..{va + size:#x} outside file-backed PT_LOAD")

    def text_slice(self, va: int, size: int) -> bytes:
        t = self.text
        if not (t["address"] <= va and va + size <= t["address"] + t["size"]):
            raise ValueError(f"Range {va:#x}..{va + size:#x} outside .text")
        off = t["offset"] + (va - t["address"])
        return self.raw[off : off + size]


def parse_elf64_object(blob: bytes, path_label: str = "<object>") -> dict:
    """Parse an ELF64 relocatable .rcgu.o file using only Python stdlib."""
    if blob[:4] != b"\x7fELF" or blob[4] != 2 or blob[5] != 1:
        raise ValueError(f"Not an ELF64 little-endian object: {path_label}")
    e_type = struct.unpack_from("<H", blob, 16)[0]
    if e_type != 1:
        raise ValueError(f"Expected ET_REL object, got e_type={e_type}: {path_label}")
    e_shoff = struct.unpack_from("<Q", blob, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", blob, 58)
    raw_secs = []
    for idx in range(e_shnum):
        off = e_shoff + idx * e_shentsize
        (
            sh_name,
            sh_type,
            sh_flags,
            sh_addr,
            sh_offset,
            sh_size,
            sh_link,
            sh_info,
            sh_addralign,
            sh_entsize,
        ) = struct.unpack_from("<IIQQQQIIQQ", blob, off)
        raw_secs.append(
            {
                "index": idx,
                "name_off": sh_name,
                "type": sh_type,
                "flags": sh_flags,
                "addr": sh_addr,
                "offset": sh_offset,
                "size": sh_size,
                "link": sh_link,
                "info": sh_info,
                "entsize": sh_entsize,
            }
        )
    shstr = raw_secs[e_shstrndx]
    shstr_data = blob[shstr["offset"] : shstr["offset"] + shstr["size"]]

    def read_cstr(buf: bytes, pos: int) -> str:
        end = buf.find(b"\x00", pos)
        if end < 0:
            raise ValueError(f"Unterminated string table entry in {path_label}")
        return buf[pos:end].decode("utf-8", errors="replace")

    for s in raw_secs:
        s["name"] = read_cstr(shstr_data, s["name_off"])
        s["data"] = b"" if s["type"] == 8 else blob[s["offset"] : s["offset"] + s["size"]]

    symtabs = [s for s in raw_secs if s["type"] == 2]
    if len(symtabs) != 1:
        raise ValueError(f"Expected single .symtab in {path_label}")
    symtab = symtabs[0]
    strtab_data = raw_secs[symtab["link"]]["data"]
    symbols = []
    for pos in range(0, symtab["size"], 24):
        st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(
            "<IBBHQQ", symtab["data"], pos
        )
        symbols.append(
            {
                "index": pos // 24,
                "name": read_cstr(strtab_data, st_name),
                "bind": st_info >> 4,
                "type": st_info & 0xF,
                "shndx": st_shndx,
                "value": st_value,
                "size": st_size,
            }
        )

    # Map (shndx, value) -> named STT_FUNC/STT_OBJECT symbol so STT_SECTION relocations resolve cleanly.
    sym_by_loc = {}
    for s in symbols:
        if s["name"] and s["type"] in (1, 2) and 0 < s["shndx"] < len(raw_secs):
            sym_by_loc.setdefault((s["shndx"], s["value"]), s["name"])

    relas_by_target_sec = {}
    for s in raw_secs:
        if s["type"] == 4:
            entries = []
            for pos in range(0, s["size"], 24):
                r_offset, r_info, r_addend = struct.unpack_from("<QQq", s["data"], pos)
                r_sym = r_info >> 32
                r_type = r_info & 0xFFFFFFFF
                sym = symbols[r_sym]
                eff_name = sym["name"]
                if not eff_name and sym["type"] == 3 and 0 < sym["shndx"] < len(raw_secs):
                    target_off = r_addend + (4 if r_type in (2, 4) else 0)
                    eff_name = sym_by_loc.get((sym["shndx"], target_off), raw_secs[sym["shndx"]]["name"])
                entries.append(
                    {
                        "offset": r_offset,
                        "kind": r_type,
                        "addend": r_addend,
                        "sym_index": r_sym,
                        "sym_name": eff_name,
                        "sym_type": sym["type"],
                        "sym_shndx": sym["shndx"],
                        "sym_value": sym["value"],
                        "sym_size": sym["size"],
                    }
                )
            entries.sort(key=lambda r: r["offset"])
            relas_by_target_sec[s["info"]] = entries

    return {
        "label": path_label,
        "blob": blob,
        "sections": raw_secs,
        "symbols": symbols,
        "relas": relas_by_target_sec,
    }


def _make_touch_linker(script_path: Path) -> Path:
    """Create a minimal cross-link placeholder that touches only `-o <path>` so Cargo exits 0."""
    script_path.parent.mkdir(parents=True, exist_ok=True)
    py_path = script_path.with_suffix(".py")
    py_path.write_text(
        "import pathlib, shlex, sys\n"
        "args = []\n"
        "for tok in sys.argv[1:]:\n"
        "    if tok.startswith('@'):\n"
        "        args.extend(shlex.split(pathlib.Path(tok[1:]).read_text()))\n"
        "    else:\n"
        "        args.append(tok)\n"
        "out = None\n"
        "i = 0\n"
        "while i < len(args):\n"
        "    if args[i] == '-o' and i + 1 < len(args):\n"
        "        out = args[i + 1]; i += 2\n"
        "    elif args[i].startswith('-o') and len(args[i]) > 2:\n"
        "        out = args[i][2:]; i += 1\n"
        "    else:\n"
        "        i += 1\n"
        "if out:\n"
        "    pathlib.Path(out).parent.mkdir(parents=True, exist_ok=True)\n"
        "    pathlib.Path(out).write_bytes(b'')\n"
    )
    sh_path = script_path.with_suffix(".sh")
    sh_path.write_text(f"#!/bin/sh\nexec {shlex.quote(sys.executable)} {shlex.quote(str(py_path))} \"$@\"\n")
    sh_path.chmod(sh_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return sh_path


def compile_profile(harness_dir: Path, profile: str, target_dir: Path) -> list:
    """Compile the offline Cargo workspace for `sim_only` or `sim_live` and parse `exch-*.rcgu.o`."""
    lockfile = harness_dir / "Cargo.lock"
    if not lockfile.is_file():
        raise ValueError(f"Missing Cargo.lock at {lockfile}")
    if "registry+" in lockfile.read_text():
        raise ValueError("Cargo.lock must contain zero external registry dependencies")

    linker = _make_touch_linker(target_dir / "touch_linker.py")
    env = dict(os.environ)
    env["RUSTFLAGS"] = "-C relocation-model=pic"
    env["CARGO_INCREMENTAL"] = "0"
    env["CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER"] = str(linker)
    env.pop("RUSTC_BOOTSTRAP", None)

    cmd = [
        "cargo",
        "+1.95.0",
        "rustc",
        "--release",
        "--offline",
        "--locked",
        "--target",
        TRIPLE,
        "--manifest-path",
        "Cargo.toml",
        "--target-dir",
        str(target_dir),
        "-p",
        "exch",
    ]
    if profile == "sim_live":
        cmd.extend(["--features", "live"])
    cmd.extend(["--", "-C", "save-temps"])

    proc = subprocess.run(cmd, cwd=str(harness_dir), env=env, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Cargo build ({profile}) failed (rc={proc.returncode}):\n{proc.stderr}\n{proc.stdout}"
        )

    deps_dir = target_dir / TRIPLE / "release" / "deps"
    obj_paths = sorted(deps_dir.glob("exch-*.rcgu.o"))
    if not obj_paths:
        raise RuntimeError(f"No exch-*.rcgu.o objects produced in {deps_dir}")
    return [parse_elf64_object(p.read_bytes(), p.name) for p in obj_paths]


def extract_compiled_twins(objs: list, profile: str) -> dict:
    """Find `Exchange<SimAux>` (and `Exchange<LiveAux>` in `sim_live`) `set_funding_params`."""
    candidates = []
    for obj in objs:
        for sym in obj["symbols"]:
            if sym["type"] != 2 or sym["size"] == 0 or sym["shndx"] == 0:
                continue
            if "set_funding_params" not in sym["name"]:
                continue
            sec = obj["sections"][sym["shndx"]]
            body = sec["data"][sym["value"] : sym["value"] + sym["size"]]
            relas = [
                r
                for r in obj["relas"].get(sym["shndx"], [])
                if sym["value"] <= r["offset"] < sym["value"] + sym["size"]
            ]
            norm_relas = [{**r, "offset": r["offset"] - sym["value"]} for r in relas]
            candidates.append(
                {
                    "obj": obj,
                    "all_objs": objs,
                    "symbol": sym["name"],
                    "shndx": sym["shndx"],
                    "st_value": sym["value"],
                    "body": body,
                    "relas": norm_relas,
                }
            )
    sim_ptr = struct.pack("<I", 0x3AC8)
    sim_len = struct.pack("<I", 0x3AD0)
    found = {}
    for cand in candidates:
        is_sim = sim_ptr in cand["body"] and sim_len in cand["body"]
        if is_sim:
            aux = "SimAux"
        elif profile == "sim_live":
            aux = "LiveAux"
        else:
            raise ValueError(
                f"Unexpected set_funding_params layout in {profile}: {cand['symbol']}"
            )
        if aux in found:
            raise ValueError(f"Duplicate compiled symbol for {aux} in {profile}")
        found[aux] = cand
    expected = {"SimAux"} if profile == "sim_only" else {"SimAux", "LiveAux"}
    if set(found.keys()) != expected:
        raise ValueError(f"Profile {profile}: expected {expected}, found {set(found.keys())}")
    return found


def resolve_object_section_ref(obj: dict, all_objs: list, reloc: dict, pc_bias: int = 4):
    """Resolve a relocation target to `(owner_obj, sec, offset_in_sec)`."""
    shndx = reloc["sym_shndx"]
    if 0 < shndx < len(obj["sections"]):
        sec = obj["sections"][shndx]
        off = reloc["sym_value"] + reloc["addend"] + pc_bias
        return obj, sec, off
    sym_name = reloc["sym_name"]
    if sym_name:
        for other in all_objs:
            for sym in other["symbols"]:
                if sym["name"] == sym_name and 0 < sym["shndx"] < len(other["sections"]):
                    sec = other["sections"][sym["shndx"]]
                    off = sym["value"] + reloc["addend"] + pc_bias
                    return other, sec, off
    raise ValueError(f"Cannot resolve section reference for relocation {reloc}")


def verify_compiled_rodata_and_relro(compiled: dict, spec: dict) -> dict:
    """Inspect compiled `.rodata`/`.data.rel.ro` tables, format template, panic msg, and vtable."""
    obj = compiled["obj"]
    all_objs = compiled["all_objs"]
    relas = compiled["relas"]
    by_role = {}
    for (_, _mode, role, _tva, _slot), rel in zip(spec["reloc_specs"], relas):
        by_role.setdefault(role, []).append(rel)

    # 1. hi and lo f64 lookup tables
    hi_obj, hi_sec, hi_off = resolve_object_section_ref(obj, all_objs, by_role["hi_f64_table"][0], 4)
    hi_vals = struct.unpack_from("<3d", hi_sec["data"], hi_off)
    if hi_vals != EXPECTED_HI:
        raise ValueError(f"{spec['key']}: compiled hi f64 table {hi_vals} != {EXPECTED_HI}")

    lo_obj, lo_sec, lo_off = resolve_object_section_ref(obj, all_objs, by_role["lo_f64_table"][0], 4)
    lo_vals = struct.unpack_from("<3d", lo_sec["data"], lo_off)
    if lo_vals != EXPECTED_LO:
        raise ValueError(f"{spec['key']}: compiled lo f64 table {lo_vals} != {EXPECTED_LO}")

    # 2. name length table [10, 13, 5]
    _len_obj, len_sec, len_off = resolve_object_section_ref(
        obj, all_objs, by_role["name_len_table"][0], 4
    )
    len_vals = struct.unpack_from("<3Q", len_sec["data"], len_off)
    if len_vals != EXPECTED_LENS:
        raise ValueError(f"{spec['key']}: compiled name len table {len_vals} != {EXPECTED_LENS}")

    # 3. name string table (32-bit PC-relative in sim1 vs 64-bit .data.rel.ro in sim2/live)
    nt_obj, nt_sec, nt_off = resolve_object_section_ref(
        obj, all_objs, by_role["name_ptr_table"][0], 4
    )
    nt_relas = {r["offset"]: r for r in nt_obj["relas"].get(nt_sec["index"], [])}
    compiled_names = []
    if spec["name_table_kind"] == "rel32_rodata":
        if ".rodata" not in nt_sec["name"]:
            raise ValueError(f"{spec['key']}: expected .rodata reltable, got {nt_sec['name']}")
        for idx, expected_len in enumerate(EXPECTED_LENS):
            entry_off = nt_off + idx * 4
            r = nt_relas.get(entry_off)
            if r is not None:
                if r["kind"] != 2:
                    raise ValueError(f"{spec['key']}: expected PC32 reltable entry at +{entry_off}")
                # S + A - P = S_str - P_table; P = P_table + 4*idx => str_off = sym_value + A - 4*idx
                _so, ssec, soff = resolve_object_section_ref(nt_obj, all_objs, r, -4 * idx)
                compiled_names.append(ssec["data"][soff : soff + expected_len])
            else:
                rel_i = struct.unpack_from("<i", nt_sec["data"], entry_off)[0]
                compiled_names.append(nt_sec["data"][nt_off + rel_i : nt_off + rel_i + expected_len])
    else:
        if ".data.rel.ro" not in nt_sec["name"]:
            raise ValueError(
                f"{spec['key']}: expected .data.rel.ro pointer table, got {nt_sec['name']}"
            )
        for idx, expected_len in enumerate(EXPECTED_LENS):
            entry_off = nt_off + idx * 8
            r = nt_relas.get(entry_off)
            if not r or r["kind"] != 1:
                raise ValueError(f"{spec['key']}: missing R_X86_64_64 ptr table entry at +{entry_off}")
            _so, ssec, soff = resolve_object_section_ref(nt_obj, all_objs, r, 0)
            compiled_names.append(ssec["data"][soff : soff + expected_len])
    if tuple(compiled_names) != EXPECTED_NAMES:
        raise ValueError(
            f"{spec['key']}: compiled name table {compiled_names!r} != {EXPECTED_NAMES!r}"
        )

    # 4. format template b"\x10Invalid funding \xc0\x00"
    _fo, fsec, foff = resolve_object_section_ref(obj, all_objs, by_role["fmt_template"][0], 4)
    fmt_bytes = fsec["data"][foff : foff + len(EXPECTED_FMT_TEMPLATE)]
    if fmt_bytes != EXPECTED_FMT_TEMPLATE:
        raise ValueError(f"{spec['key']}: compiled fmt template {fmt_bytes!r} != {EXPECTED_FMT_TEMPLATE!r}")

    # 5. panic unwrap message
    _uo, usec, uoff = resolve_object_section_ref(obj, all_objs, by_role["unwrap_msg"][0], 4)
    unwrap_bytes = usec["data"][uoff : uoff + len(EXPECTED_UNWRAP_MSG)]
    if unwrap_bytes != EXPECTED_UNWRAP_MSG:
        raise ValueError(f"{spec['key']}: compiled unwrap msg {unwrap_bytes!r}")

    # 6. L1Error Debug vtable (drop_in_place<L1Error>, size=0x70, align=0x10, Debug::fmt)
    vt_obj, vt_sec, vt_off = resolve_object_section_ref(
        obj, all_objs, by_role["l1error_debug_vtable"][0], 4
    )
    vt_size, vt_align = struct.unpack_from("<QQ", vt_sec["data"], vt_off + 8)
    if (vt_size, vt_align) != (EXPECTED_VTABLE_SIZE, EXPECTED_VTABLE_ALIGN):
        raise ValueError(
            f"{spec['key']}: compiled Debug vtable size/align {(vt_size, vt_align)} != (0x70, 0x10)"
        )
    vt_relas = {r["offset"]: r for r in vt_obj["relas"].get(vt_sec["index"], [])}
    vt_drop = vt_relas.get(vt_off)
    vt_fmt = vt_relas.get(vt_off + 24)
    if not vt_drop or not ROLE_SYM_PATTERNS["drop_l1error"].search(vt_drop["sym_name"]):
        raise ValueError(f"{spec['key']}: compiled vtable[0] drop mismatch: {vt_drop}")
    if not vt_fmt or "Debug" not in vt_fmt["sym_name"] or "fmt" not in vt_fmt["sym_name"]:
        raise ValueError(f"{spec['key']}: compiled vtable[3] Debug::fmt mismatch: {vt_fmt}")

    # 7. panic Location struct (ptr, len, line, col)
    loc_obj, loc_sec, loc_off = resolve_object_section_ref(
        obj, all_objs, by_role["panic_location"][0], 4
    )
    loc_len, loc_line, loc_col = struct.unpack_from("<QII", loc_sec["data"], loc_off + 8)
    loc_relas = {r["offset"]: r for r in loc_obj["relas"].get(loc_sec["index"], [])}
    loc_ptr = loc_relas.get(loc_off)
    if not loc_ptr or loc_ptr["kind"] != 1:
        raise ValueError(f"{spec['key']}: missing compiled panic Location file pointer")
    _lo, lssec, lsoff = resolve_object_section_ref(loc_obj, all_objs, loc_ptr, 0)
    loc_file = lssec["data"][lsoff : lsoff + loc_len].decode("utf-8")
    if loc_file != "exch/src/main.rs":
        raise ValueError(f"{spec['key']}: unexpected compiled panic Location file {loc_file!r}")

    return {
        "hi_f64_table": list(hi_vals),
        "lo_f64_table": list(lo_vals),
        "name_len_table": list(len_vals),
        "name_table_kind": spec["name_table_kind"],
        "name_table_strings": [x.decode("ascii") for x in compiled_names],
        "fmt_template_hex": fmt_bytes.hex(),
        "unwrap_message": unwrap_bytes.decode("ascii"),
        "vtable_size": vt_size,
        "vtable_align": vt_align,
        "vtable_drop_symbol": vt_drop["sym_name"],
        "vtable_debug_fmt_symbol": vt_fmt["sym_name"],
        "compiled_panic_location": {"file": loc_file, "line": loc_line, "col": loc_col},
    }


def verify_node_context(image: NodeImage, spec: dict) -> dict:
    """Verify node #115 GOT slots, .rodata/.data.rel.ro tables, vtable, Location, and callers."""
    # 1. GOT slots in .rela.dyn
    for slot, (callee, role) in GOT_SLOTS.items():
        actual = image.rela_dyn.get(slot)
        if actual != (8, callee):
            raise ValueError(
                f"Node #115 GOT slot {slot:#x} ({role}) expected (8, {callee:#x}), got {actual}"
            )

    # 2. .rodata f64 & len tables
    hi_vals = struct.unpack("<3d", image.read_va(spec["hi_table_va"], 24))
    lo_vals = struct.unpack("<3d", image.read_va(spec["lo_table_va"], 24))
    len_vals = struct.unpack("<3Q", image.read_va(spec["len_table_va"], 24))
    if hi_vals != EXPECTED_HI:
        raise ValueError(f"Node #115 {spec['key']} hi table {hi_vals} != {EXPECTED_HI}")
    if lo_vals != EXPECTED_LO:
        raise ValueError(f"Node #115 {spec['key']} lo table {lo_vals} != {EXPECTED_LO}")
    if len_vals != EXPECTED_LENS:
        raise ValueError(f"Node #115 {spec['key']} len table {len_vals} != {EXPECTED_LENS}")

    # 3. name table (rel32 vs abs64 via .rela.dyn)
    if spec["name_table_kind"] == "rel32_rodata":
        offs = struct.unpack("<3i", image.read_va(spec["name_table_va"], 12))
        if offs != EXPECTED_REL_NAME_OFFS:
            raise ValueError(f"Node #115 {spec['key']} rel32 offsets {offs} != {EXPECTED_REL_NAME_OFFS}")
        names = tuple(
            image.read_va(spec["name_table_va"] + rel_off, length)
            for rel_off, length in zip(offs, EXPECTED_LENS)
        )
    else:
        ptrs = []
        for idx in range(3):
            slot = spec["name_table_va"] + idx * 8
            entry = image.rela_dyn.get(slot)
            if not entry or entry[0] != 8:
                raise ValueError(f"Node #115 {spec['key']} missing RELATIVE entry at {slot:#x}")
            ptrs.append(entry[1])
        if tuple(ptrs) != EXPECTED_ABS_NAME_PTRS:
            raise ValueError(f"Node #115 {spec['key']} abs64 ptrs {ptrs} != {EXPECTED_ABS_NAME_PTRS}")
        names = tuple(image.read_va(p, length) for p, length in zip(ptrs, EXPECTED_LENS))
    if names != EXPECTED_NAMES:
        raise ValueError(f"Node #115 {spec['key']} name strings {names!r} != {EXPECTED_NAMES!r}")

    # 4. format template & unwrap message
    if image.read_va(0x431A81, len(EXPECTED_FMT_TEMPLATE)) != EXPECTED_FMT_TEMPLATE:
        raise ValueError("Node #115 format template at 0x431a81 mismatch")
    if image.read_va(0x7C95FA, len(EXPECTED_UNWRAP_MSG)) != EXPECTED_UNWRAP_MSG:
        raise ValueError("Node #115 unwrap message at 0x7c95fa mismatch")

    # 5. L1Error Debug vtable at 0x6484140
    if image.rela_dyn.get(EXPECTED_VTABLE_VA) != (8, EXPECTED_VTABLE_DROP_VA):
        raise ValueError("Node #115 vtable[0] drop_in_place<L1Error> mismatch")
    if image.rela_dyn.get(EXPECTED_VTABLE_VA + 24) != (8, EXPECTED_VTABLE_DEBUG_FMT_VA):
        raise ValueError("Node #115 vtable[3] Debug::fmt mismatch")
    vsz, valign = struct.unpack("<QQ", image.read_va(EXPECTED_VTABLE_VA + 8, 16))
    if (vsz, valign) != (EXPECTED_VTABLE_SIZE, EXPECTED_VTABLE_ALIGN):
        raise ValueError(f"Node #115 vtable size/align {(vsz, valign)} != (0x70, 0x10)")

    # 6. Panic Location at 0x6483e20 (l1/src/dex_registry/perp_dex.rs:34:33)
    if image.rela_dyn.get(EXPECTED_PANIC_LOC_VA) != (8, EXPECTED_PANIC_FILE_VA):
        raise ValueError("Node #115 panic Location pointer mismatch")
    plen, pline, pcol = struct.unpack("<QII", image.read_va(EXPECTED_PANIC_LOC_VA + 8, 16))
    pfile = image.read_va(EXPECTED_PANIC_FILE_VA, plen)
    if (pfile, pline, pcol) != (EXPECTED_PANIC_FILE, EXPECTED_PANIC_LINE, EXPECTED_PANIC_COL):
        raise ValueError(f"Node #115 panic Location mismatch: {(pfile, pline, pcol)}")

    # 7. Inbound caller FDE + 3 exact call sites (InterestRate=1, Clamp=2, Multiplier=0)
    cfr = image.unwind_target.frame(spec["caller_va"])
    if cfr["range"] != spec["caller_fde_range"]:
        raise ValueError(
            f"Node #115 caller {spec['caller_va']:#x} FDE range {cfr['range']} != {spec['caller_fde_range']}"
        )
    verified_sites = []
    for site_va, field_name, prefix in spec["caller_sites"]:
        if not (spec["caller_va"] <= site_va < spec["caller_va"] + spec["caller_fde_range"]):
            raise ValueError(f"Caller site {site_va:#x} outside caller FDE")
        pre = image.text_slice(site_va - len(prefix), len(prefix))
        if pre != prefix:
            raise ValueError(
                f"Caller site {site_va:#x} ({field_name}) arg prefix {pre.hex()} != {prefix.hex()}"
            )
        call_ins = image.text_slice(site_va, 5)
        if call_ins[0] != 0xE8:
            raise ValueError(f"Caller site {site_va:#x} is not direct call e8")
        disp = struct.unpack_from("<i", call_ins, 1)[0]
        dst = site_va + 5 + disp
        if dst != spec["start"]:
            raise ValueError(f"Caller site {site_va:#x} targets {dst:#x}, expected {spec['start']:#x}")
        verified_sites.append(
            {
                "site_va": hex(site_va),
                "offset_in_caller": hex(site_va - spec["caller_va"]),
                "funding_field": field_name,
            }
        )

    return {
        "caller_va": hex(spec["caller_va"]),
        "caller_fde_bytes": spec["caller_fde_range"],
        "caller_sites": verified_sites,
        "node_panic_location": {
            "va": hex(EXPECTED_PANIC_LOC_VA),
            "file": EXPECTED_PANIC_FILE.decode("ascii"),
            "line": EXPECTED_PANIC_LINE,
            "col": EXPECTED_PANIC_COL,
        },
        "node_vtable": {
            "va": hex(EXPECTED_VTABLE_VA),
            "drop_va": hex(EXPECTED_VTABLE_DROP_VA),
            "debug_fmt_va": hex(EXPECTED_VTABLE_DEBUG_FMT_VA),
            "size": EXPECTED_VTABLE_SIZE,
            "align": EXPECTED_VTABLE_ALIGN,
        },
    }


def bind_and_check_relocations(
    target_body: bytes, source_body: bytes, relas: list, spec: dict, *, check_compiled_symbols: bool
) -> list:
    """Bind all 46 relocations 1-to-1 against node #115 displacements, GOT slots, and symbols."""
    specs = spec["reloc_specs"]
    if len(relas) != EXPECTED_RELOC_COUNT or len(specs) != EXPECTED_RELOC_COUNT:
        raise ValueError(f"{spec['key']}: expected {EXPECTED_RELOC_COUNT} relocs, got {len(relas)}")

    role_symbols = {}
    records = []
    for idx, (expected, rel) in enumerate(zip(specs, relas)):
        exp_off, exp_mode, exp_role, exp_tva, exp_got = expected
        if rel["offset"] != exp_off:
            raise ValueError(
                f"{spec['key']} reloc[{idx}] ({exp_role}): offset {rel['offset']} != {exp_off}"
            )
        kind = rel["kind"]
        if exp_mode == "call_rel32":
            if kind != 4 or rel["addend"] != -4:
                raise ValueError(f"{spec['key']} reloc[{idx}] ({exp_role}): bad PLT32 {rel}")
            if target_body[exp_off - 1] != 0xE8 or source_body[exp_off - 1] != 0xE8:
                raise ValueError(f"{spec['key']} reloc[{idx}] ({exp_role}): expected e8 call")
        elif exp_mode == "call_got":
            if kind not in (9, 41, 42) or rel["addend"] != -4:
                raise ValueError(f"{spec['key']} reloc[{idx}] ({exp_role}): bad GOTPCREL {rel}")
            if (
                target_body[exp_off - 2 : exp_off] != b"\xff\x15"
                or source_body[exp_off - 2 : exp_off] != b"\xff\x15"
            ):
                raise ValueError(f"{spec['key']} reloc[{idx}] ({exp_role}): expected ff 15 call")
        elif exp_mode == "lea_rip":
            if kind != 2:
                raise ValueError(f"{spec['key']} reloc[{idx}] ({exp_role}): expected PC32 {rel}")
        else:
            raise ValueError(f"Unknown reloc mode: {exp_mode}")

        # Verify target binary displacement points to exact expected VA / GOT slot
        disp = struct.unpack_from("<i", target_body, exp_off)[0]
        dst = spec["start"] + exp_off + 4 + disp
        expected_dst = exp_got if exp_got is not None else exp_tva
        if dst != expected_dst:
            raise ValueError(
                f"{spec['key']} reloc[{idx}] ({exp_role}): target dst {dst:#x} != {expected_dst:#x}"
            )

        sym_name = rel.get("sym_name", rel.get("symbol", ""))
        if check_compiled_symbols:
            pat = ROLE_SYM_PATTERNS.get(exp_role)
            if pat is not None and not pat.search(sym_name):
                raise ValueError(
                    f"{spec['key']} reloc[{idx}] ({exp_role}): compiled symbol {sym_name!r} mismatch"
                )
            if exp_role in ("drop_l1error", "dying_next", "vecdeque_drop", "sdallocx"):
                # ThinLTO internalizes a cross-CGU copy with a `.llvm.<hash>` suffix while preserving
                # the identical Rust monomorphization symbol hash (ICF merges them to 0x42320d0 in node #115).
                norm_sym = re.sub(r"\.llvm\.\d+$", "", sym_name)
                prev = role_symbols.setdefault(exp_role, norm_sym)
                if prev != norm_sym:
                    raise ValueError(
                        f"{spec['key']} reloc[{idx}] ({exp_role}): split symbol {sym_name!r} != {prev!r}"
                    )

        row = {
            "offset": exp_off,
            "width": 4,
            "kind": kind,
            "addend": rel["addend"],
            "role": exp_role,
            "mode": exp_mode,
            "symbol": sym_name,
            "target_va": hex(exp_tva),
        }
        if exp_got is not None:
            row["got_slot"] = hex(exp_got)
        records.append(row)
    return records


def verify_body_comparison(
    source_body: bytes, target_body: bytes, reloc_rows: list, spec: dict
) -> dict:
    """Run `byte_progress.compare` and enforce exact extent, 0 non-reloc diffs, and offsets."""
    if len(source_body) != EXTENT or len(target_body) != EXTENT:
        raise ValueError(
            f"{spec['key']}: extent mismatch source={len(source_body)} target={len(target_body)}"
        )
    # Confirm perp_dexs field displacement (+0x3ac8/+0x3ad0 vs +0x4638/+0x4640) is present in code
    ptr_disp = struct.pack("<I", spec["perp_dexs_offset"] + 8)
    len_disp = struct.pack("<I", spec["perp_dexs_offset"] + 16)
    if ptr_disp not in source_body or len_disp not in source_body:
        raise ValueError(f"{spec['key']}: missing expected perp_dexs field offsets in source body")

    cmp_res = bp.compare(source_body, target_body, reloc_rows)
    if not cmp_res["relocation_qualified"]:
        raise ValueError(
            f"{spec['key']}: non-relocation mismatches at {cmp_res['non_relocation_difference_offsets'][:10]}"
        )
    if cmp_res["non_relocation_bytes"] != EXPECTED_NON_RELOC_BYTES:
        raise ValueError(
            f"{spec['key']}: non_relocation_bytes={cmp_res['non_relocation_bytes']} != {EXPECTED_NON_RELOC_BYTES}"
        )
    if cmp_res["equal_non_relocation_bytes"] != EXPECTED_NON_RELOC_BYTES:
        raise ValueError(f"{spec['key']}: incomplete non-reloc match")
    return cmp_res


def verify_compiled_unwind(compiled: dict, image: NodeImage, spec: dict) -> dict:
    """Verify compiled object `.eh_frame` + `.gcc_except_table` against node #115."""
    uobj = uc.Object(compiled["obj"]["blob"])
    src_frame = uobj.frame(compiled["shndx"], compiled["st_value"])
    if src_frame is None:
        raise ValueError(f"{spec['key']}: compiled object has no FDE")
    tgt_frame = image.unwind_target.frame(spec["start"])
    verdict = uc.cause(src_frame, tgt_frame)
    if verdict != "equal":
        raise ValueError(f"{spec['key']}: unwind verdict {verdict!r} != 'equal'")
    src_digest = ur.frame_digest(src_frame)
    tgt_digest = ur.frame_digest(tgt_frame)
    if src_digest != tgt_digest or src_digest != spec["unwind_digest"]:
        raise ValueError(
            f"{spec['key']}: unwind digest {src_digest} vs target {tgt_digest} vs expected {spec['unwind_digest']}"
        )
    fde_b, lsda_b = ur.frame_sizes(tgt_frame)
    if (fde_b, lsda_b, len(tgt_frame["sites"])) != (
        spec["fde_bytes"],
        spec["lsda_bytes"],
        spec["lsda_sites"],
    ):
        raise ValueError(f"{spec['key']}: unwind sizes mismatch {(fde_b, lsda_b)}")

    # Also invoke tools/unwind_compare_115.py CLI directly on the rebuilt object bytes
    with tempfile.NamedTemporaryFile(suffix=".rcgu.o") as tmp_obj:
        tmp_obj.write(compiled["obj"]["blob"])
        tmp_obj.flush()
        proc = subprocess.run(
            [
                sys.executable,
                str(ROOT / "tools/unwind_compare_115.py"),
                tmp_obj.name,
                compiled["symbol"],
                f"{spec['start']:#x}",
            ],
            capture_output=True,
            text=True,
            cwd=str(ROOT),
        )
        if proc.returncode != 0 or "result equal" not in proc.stdout:
            raise RuntimeError(
                f"unwind_compare_115.py CLI failed for {spec['key']}:\n{proc.stdout}\n{proc.stderr}"
            )

    rec = {
        "result": "equal",
        "record": src_digest,
        "fde_bytes": fde_b,
        "lsda_bytes": lsda_b,
        "evidence": f"{PACKET_REL}/records.json",
    }
    ur.validate_unwind_record(rec, spec["start"], image.unwind_target)
    return {
        **rec,
        "lsda_sites": len(tgt_frame["sites"]),
        "cfa_bytes": len(tgt_frame["cfa"]),
        "personality": tgt_frame["personality"],
    }


def build_all(harness_dir: Path, image: NodeImage) -> tuple:
    """Build both profiles once into a temp dir, verify all 3 twins, return (bodies_bytes, records_doc, compiled_map)."""
    with tempfile.TemporaryDirectory(prefix="re010_funding_") as tmp:
        tmp_path = Path(tmp)
        objs_sim = compile_profile(harness_dir, "sim_only", tmp_path / "t_sim_only")
        objs_live = compile_profile(harness_dir, "sim_live", tmp_path / "t_sim_live")
        twins_sim = extract_compiled_twins(objs_sim, "sim_only")
        twins_live = extract_compiled_twins(objs_live, "sim_live")

    compiled_map = {
        "sim1": twins_sim["SimAux"],
        "sim2": twins_live["SimAux"],
        "live": twins_live["LiveAux"],
    }

    bodies = bytearray()
    records = []
    for spec in TWIN_SPECS:
        comp = compiled_map[spec["key"]]
        source_body = comp["body"]
        target_body = image.text_slice(spec["start"], EXTENT)
        if len(bodies) != spec["source_offset"]:
            raise ValueError("Source offset invariant broken")
        node_ctx = verify_node_context(image, spec)
        reloc_rows = bind_and_check_relocations(
            target_body, source_body, comp["relas"], spec, check_compiled_symbols=True
        )
        cmp_res = verify_body_comparison(source_body, target_body, reloc_rows, spec)
        data_res = verify_compiled_rodata_and_relro(comp, spec)
        unwind_res = verify_compiled_unwind(comp, image, spec)
        bodies.extend(source_body)
        records.append(
            {
                "id": spec["id"],
                "key": spec["key"],
                "component": "exchange",
                "target": "node115",
                "profile": spec["profile"],
                "aux_type": spec["aux_type"],
                "start": spec["start"],
                "end": spec["end"],
                "address": hex(spec["start"]),
                "end_hex": hex(spec["end"]),
                "bytes": EXTENT,
                "perp_dexs_offset": hex(spec["perp_dexs_offset"]),
                "source_offset": spec["source_offset"],
                "source_body_sha256": sha256_bytes(source_body),
                "target_body_sha256": sha256_bytes(target_body),
                "compiled_symbol": comp["symbol"],
                "comparison": {
                    "bytes": cmp_res["bytes"],
                    "raw_equal_bytes": cmp_res["raw_equal_bytes"],
                    "relocation_bytes": cmp_res["relocation_bytes"],
                    "non_relocation_bytes": cmp_res["non_relocation_bytes"],
                    "equal_non_relocation_bytes": cmp_res["equal_non_relocation_bytes"],
                    "raw_equal": cmp_res["raw_equal"],
                    "relocation_qualified": cmp_res["relocation_qualified"],
                },
                "unwind": unwind_res,
                "compiled_data": data_res,
                "node_context": node_ctx,
                "relocations": reloc_rows,
            }
        )

    doc = {
        "schema_version": 1,
        "packet": PACKET_REL,
        "component": "exchange",
        "issue": 3919,
        "target_path": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "toolchain": "rustc 1.95.0 (x86_64-unknown-linux-gnu, opt-level=3, overflow-checks=true, lto=thin, relocation-model=pic)",
        "total_bytes": len(bodies),
        "bodies_sha256": sha256_bytes(bytes(bodies)),
        "records": records,
    }
    return bytes(bodies), doc, compiled_map


def replay_committed(image: NodeImage, packet_dir: Path = PACKET_DIR) -> tuple:
    """Verify committed `bodies.bin` and `records.json` directly against node #115."""
    bodies = (packet_dir / "bodies.bin").read_bytes()
    doc = bp.loads_evidence((packet_dir / "records.json").read_bytes())
    if doc["target_sha256"] != TARGET_SHA256:
        raise ValueError("Committed records.json target_sha256 mismatch")
    if len(bodies) != EXTENT * len(TWIN_SPECS):
        raise ValueError(f"Committed bodies.bin length {len(bodies)} != {EXTENT * len(TWIN_SPECS)}")
    if doc["bodies_sha256"] != sha256_bytes(bodies):
        raise ValueError("Committed bodies_sha256 mismatch")
    if len(doc["records"]) != len(TWIN_SPECS):
        raise ValueError("Committed records count mismatch")

    for spec, rec in zip(TWIN_SPECS, doc["records"]):
        if rec["id"] != spec["id"] or rec["start"] != spec["start"] or rec["end"] != spec["end"]:
            raise ValueError(f"Committed record metadata mismatch for {spec['key']}")
        off = spec["source_offset"]
        source_body = bodies[off : off + EXTENT]
        target_body = image.text_slice(spec["start"], EXTENT)
        if sha256_bytes(source_body) != rec["source_body_sha256"]:
            raise ValueError(f"{spec['key']}: committed source_body_sha256 mismatch")
        if sha256_bytes(target_body) != rec["target_body_sha256"]:
            raise ValueError(f"{spec['key']}: committed target_body_sha256 mismatch")
        verify_node_context(image, spec)
        bind_and_check_relocations(
            target_body, source_body, rec["relocations"], spec, check_compiled_symbols=False
        )
        cmp_res = verify_body_comparison(source_body, target_body, rec["relocations"], spec)
        if cmp_res["raw_equal_bytes"] != rec["comparison"]["raw_equal_bytes"]:
            raise ValueError(f"{spec['key']}: committed raw_equal_bytes mismatch")
        u_check = {
            k: rec["unwind"][k]
            for k in ("result", "record", "fde_bytes", "lsda_bytes", "evidence")
        }
        ur.validate_unwind_record(u_check, spec["start"], image.unwind_target)
    return bodies, doc


def run_replay_controls(image: NodeImage, bodies: bytes, doc: dict) -> dict:
    """Run exhaustive deterministic negative/corruption controls on committed artifacts."""
    non_reloc_flips = 0
    for spec, rec in zip(TWIN_SPECS, doc["records"]):
        off = spec["source_offset"]
        source_body = bodies[off : off + EXTENT]
        target_body = image.text_slice(spec["start"], EXTENT)
        relocs = rec["relocations"]
        reloc_mask = set()
        for r in relocs:
            reloc_mask.update(range(r["offset"], r["offset"] + 4))

        # 1. Exhaustive single-byte flip on every non-relocation byte (2,312 per twin = 6,936 total)
        mut = bytearray(source_body)
        for idx in range(EXTENT):
            if idx in reloc_mask:
                continue
            mut[idx] ^= 1
            res = bp.compare(bytes(mut), target_body, relocs)
            if res["relocation_qualified"] or res["non_relocation_difference_offsets"] != [idx]:
                raise AssertionError(f"Non-reloc flip at {spec['key']}+{idx} was not detected")
            mut[idx] ^= 1
            non_reloc_flips += 1

        # 2. Extent truncation / extension rejected
        for bad_body in (source_body[:-1], source_body + b"\x00"):
            try:
                verify_body_comparison(bad_body, target_body, relocs, spec)
            except ValueError:
                pass
            else:
                raise AssertionError(f"{spec['key']}: bad extent accepted")

        # 3. Relocation drop / offset shift / kind mutation rejected
        for bad_relocs in (
            relocs[:-1],
            [{**relocs[0], "offset": relocs[0]["offset"] + 1}, *relocs[1:]],
            [{**relocs[0], "kind": 2}, *relocs[1:]],
        ):
            try:
                bind_and_check_relocations(
                    target_body, source_body, bad_relocs, spec, check_compiled_symbols=False
                )
            except ValueError:
                pass
            else:
                raise AssertionError(f"{spec['key']}: corrupted relocation accepted")

        # 4. Unwind record tamper (digest, fde_bytes, lsda_bytes, verdict) rejected
        base_u = {
            k: rec["unwind"][k]
            for k in ("result", "record", "fde_bytes", "lsda_bytes", "evidence")
        }
        bad_dig = ("0" if base_u["record"][0] != "0" else "1") + base_u["record"][1:]
        for bad_u in (
            {**base_u, "record": bad_dig},
            {**base_u, "fde_bytes": base_u["fde_bytes"] + 4},
            {**base_u, "lsda_bytes": base_u["lsda_bytes"] + 1},
            {**base_u, "result": "padding"},
        ):
            try:
                ur.validate_unwind_record(bad_u, spec["start"], image.unwind_target)
            except ValueError:
                pass
            else:
                raise AssertionError(f"{spec['key']}: corrupted unwind accepted")

    # 5. Cross-twin body swaps rejected (all 6 off-diagonal pairs)
    cross_swaps = 0
    for i, spec in enumerate(TWIN_SPECS):
        target_body = image.text_slice(spec["start"], EXTENT)
        relocs = doc["records"][i]["relocations"]
        for j, other_spec in enumerate(TWIN_SPECS):
            if i == j:
                continue
            other_body = bodies[other_spec["source_offset"] : other_spec["source_offset"] + EXTENT]
            try:
                verify_body_comparison(other_body, target_body, relocs, spec)
            except ValueError:
                cross_swaps += 1
            else:
                raise AssertionError(f"Cross-twin swap {other_spec['key']} -> {spec['key']} accepted")

    # 6. Node #115 GOT slot tamper rejected
    saved_got = image.rela_dyn[0x64E4E60]
    try:
        image.rela_dyn[0x64E4E60] = (8, saved_got[1] + 16)
        try:
            verify_node_context(image, TWIN_SPECS[0])
        except ValueError:
            pass
        else:
            raise AssertionError("Corrupted GOT slot accepted")
    finally:
        image.rela_dyn[0x64E4E60] = saved_got

    # 7. LFS pointer stub rejected
    with tempfile.NamedTemporaryFile() as stub:
        stub.write(b"version https://git-lfs.github.com/spec/v1\noid sha256:0000\nsize 10\n")
        stub.flush()
        try:
            NodeImage(Path(stub.name))
        except ValueError:
            pass
        else:
            raise AssertionError("Git LFS pointer stub accepted")

    return {
        "non_reloc_flips_rejected": non_reloc_flips,
        "cross_twin_swaps_rejected": cross_swaps,
        "extent_reloc_unwind_got_lfs_controls": "pass",
    }


def run_compiled_mutation_controls(image: NodeImage, compiled_map: dict) -> dict:
    """Run real compiled source-mutation controls and object `.eh_frame`/LSDA corruption controls."""
    # Control A: mutate LiveAux size 0xb70 -> 0xb78; 0x55a51b0 must fail while 0x55a47f0 still passes
    with tempfile.TemporaryDirectory(prefix="re010_mut_aux_") as tmp:
        mut_harness = Path(tmp) / "harness"
        shutil.copytree(HARNESS_DIR, mut_harness)
        main_rs = mut_harness / "exch/src/main.rs"
        text = main_rs.read_text()
        mutated = text.replace("pub struct LiveAux(pub [u8; 0xb70]);", "pub struct LiveAux(pub [u8; 0xb78]);", 1)
        if mutated == text:
            raise AssertionError("LiveAux mutation pattern not found")
        main_rs.write_text(mutated)
        objs = compile_profile(mut_harness, "sim_live", Path(tmp) / "target")
        twins = extract_compiled_twins(objs, "sim_live")
        # SimAux (0x55a47f0) still passes
        sim_spec = TWIN_SPECS[1]
        sim_tgt = image.text_slice(sim_spec["start"], EXTENT)
        sim_rels = bind_and_check_relocations(
            sim_tgt, twins["SimAux"]["body"], twins["SimAux"]["relas"], sim_spec, check_compiled_symbols=True
        )
        verify_body_comparison(twins["SimAux"]["body"], sim_tgt, sim_rels, sim_spec)
        # LiveAux (0x55a51b0) MUST fail
        live_spec = TWIN_SPECS[2]
        live_tgt = image.text_slice(live_spec["start"], EXTENT)
        try:
            live_rels = bind_and_check_relocations(
                live_tgt, twins["LiveAux"]["body"], twins["LiveAux"]["relas"], live_spec, check_compiled_symbols=True
            )
            live_cmp = bp.compare(twins["LiveAux"]["body"], live_tgt, live_rels)
        except ValueError:
            live_diff_count = -1
        else:
            if live_cmp["relocation_qualified"]:
                raise AssertionError("LiveAux 0xb70->0xb78 mutation unexpectedly matched 0x55a51b0")
            live_diff_count = len(live_cmp["non_relocation_difference_offsets"])

    # Control B: mutate Multiplier upper bound 10.0 -> 11.0; compiled .rodata hi-table check must fail
    with tempfile.TemporaryDirectory(prefix="re010_mut_hi_") as tmp:
        mut_harness = Path(tmp) / "harness"
        shutil.copytree(HARNESS_DIR, mut_harness)
        ext_rs = mut_harness / "ext/src/lib.rs"
        text = ext_rs.read_text()
        mutated = text.replace("Self::Multiplier => (10.0, 0.0),", "Self::Multiplier => (11.0, 0.0),", 1)
        if mutated == text:
            raise AssertionError("Multiplier bound mutation pattern not found")
        ext_rs.write_text(mutated)
        objs = compile_profile(mut_harness, "sim_only", Path(tmp) / "target")
        twins = extract_compiled_twins(objs, "sim_only")
        try:
            verify_compiled_rodata_and_relro(twins["SimAux"], TWIN_SPECS[0])
        except ValueError as exc:
            if "11.0" not in str(exc):
                raise AssertionError(f"Unexpected rodata mutation error: {exc}") from exc
        else:
            raise AssertionError("Multiplier 10.0->11.0 mutation was not caught by .rodata check")

    # Control C: corrupt the compiled function's exact `.eh_frame` FDE & `.gcc_except_table` LSDA
    unwind_corruptions = 0
    for spec in TWIN_SPECS:
        comp = compiled_map[spec["key"]]
        obj = comp["obj"]
        eh_secs = [s for s in obj["sections"] if s["name"] == ".eh_frame" and s["size"] > 0]
        if len(eh_secs) != 1:
            raise AssertionError(f"Expected unique .eh_frame in {spec['key']}")
        eh = eh_secs[0]
        eh_relas = obj["relas"].get(eh["index"], [])
        fde_relas = [
            r
            for r in eh_relas
            if r["sym_shndx"] == comp["shndx"] and r["sym_value"] + r["addend"] == comp["st_value"]
        ]
        if not fde_relas:
            raise AssertionError(f"Missing .eh_frame FDE reloc for {spec['key']}")
        # Corrupt the range field (+4 bytes after initial_location reloc in the FDE)
        fde_range_off = eh["offset"] + fde_relas[0]["offset"] + 4
        bad_eh = bytearray(obj["blob"])
        bad_eh[fde_range_off] ^= 1
        bad_comp = {**comp, "obj": {**obj, "blob": bytes(bad_eh)}}
        try:
            verify_compiled_unwind(bad_comp, image, spec)
        except (ValueError, RuntimeError):
            unwind_corruptions += 1
        else:
            raise AssertionError(f"{spec['key']}: corrupted .eh_frame FDE was accepted")

        # Locate exact LSDA via FDE's .rela.eh_frame LSDA pointer (fde_off + 9), fallback to section name
        lsda_relas = [
            r
            for r in eh_relas
            if r["offset"] == fde_relas[0]["offset"] + 9 and 0 < r["sym_shndx"] < len(obj["sections"])
        ]
        if lsda_relas:
            lsda_r = lsda_relas[0]
            lsda = obj["sections"][lsda_r["sym_shndx"]]
            lsda_start = lsda["offset"] + lsda_r["sym_value"] + lsda_r["addend"]
        else:
            lsda_secs = [
                s
                for s in obj["sections"]
                if s["name"] == ".gcc_except_table." + comp["symbol"] and s["size"] > 0
            ]
            if not lsda_secs:
                lsda_secs = [
                    s
                    for s in obj["sections"]
                    if s["name"].startswith(".gcc_except_table")
                    and comp["symbol"] in s["name"]
                    and s["size"] > 0
                ]
            if not lsda_secs:
                raise AssertionError(f"Missing .gcc_except_table for {spec['key']}")
            lsda = lsda_secs[0]
            lsda_start = lsda["offset"]
        bad_lsda = bytearray(obj["blob"])
        # Flip byte +4 (first call-site ULEB entry, past the 4-byte LSDA header, avoiding trailing alignment padding)
        bad_lsda[lsda_start + 4] ^= 0x01
        bad_comp = {**comp, "obj": {**obj, "blob": bytes(bad_lsda)}}
        try:
            verify_compiled_unwind(bad_comp, image, spec)
        except (ValueError, RuntimeError):
            unwind_corruptions += 1
        else:
            raise AssertionError(f"{spec['key']}: corrupted .gcc_except_table LSDA was accepted")

    return {
        "live_aux_0xb78_non_reloc_diffs": live_diff_count,
        "multiplier_11_rodata_rejected": True,
        "compiled_unwind_corruptions_rejected": unwind_corruptions,
    }


def write_shard_and_register(bodies: bytes, doc: dict) -> None:
    """Write the dedicated byte-window shard and surgically register it in `research/byte-windows.json`."""
    shard_windows = []
    for idx, (spec, rec) in enumerate(zip(TWIN_SPECS, doc["records"])):
        shard_windows.append(
            {
                "id": spec["id"],
                "component": "exchange",
                "target": "node115",
                "start": spec["start"],
                "end": spec["end"],
                "label": spec["label"],
                "source_kind": "Clean-room offline Rust 1.95.0 ThinLTO rebuild (stand-in types/callees)",
                "boundary_basis": (
                    "Complete node #115 .text FDE (2,496 B), exact unwind program & LSDA (14 sites), "
                    "all 46 relocation fields, GOT slots, .rodata/.data.rel.ro tables, and 3 inbound caller sites verified"
                ),
                "target_body_sha256": rec["target_body_sha256"],
                "evidence": f"{PACKET_REL}/records.json",
                "source": {
                    "path": f"{PACKET_REL}/bodies.bin",
                    "encoding": "binary",
                    "offset": spec["source_offset"],
                    "length": EXTENT,
                    "body_sha256": rec["source_body_sha256"],
                },
                "relocations": {
                    "path": f"{PACKET_REL}/records.json",
                    "pointer": ["records", idx, "relocations"],
                },
            }
        )
    shard_doc = {"schema_version": 1, "windows": shard_windows}
    shard_path = ROOT / SHARD_REL
    shard_bytes = (json.dumps(shard_doc, indent=2) + "\n").encode("utf-8")
    shard_path.write_bytes(shard_bytes)

    reg_path = ROOT / REGISTRY_REL
    reg = bp.loads_evidence(reg_path.read_bytes())
    if SHARD_REL not in reg["shards"]:
        reg["shards"].append(SHARD_REL)
    reg["evidence_sha256"][SHARD_REL] = sha256_bytes(shard_bytes)
    reg["evidence_sha256"][f"{PACKET_REL}/bodies.bin"] = sha256_bytes(bodies)
    reg["evidence_sha256"][f"{PACKET_REL}/records.json"] = sha256_bytes(
        (PACKET_DIR / "records.json").read_bytes()
    )
    reg_bytes = (json.dumps(reg, separators=(",", ":")) + "\n").encode("utf-8")
    reg_path.write_bytes(reg_bytes)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="Compile harness and write bodies.bin & records.json")
    parser.add_argument("--write-shard", action="store_true", help="Write shard JSON and register in research/byte-windows.json")
    parser.add_argument("--rebuild", action="store_true", help="Run 2 independent offline builds and compare to committed artifacts")
    parser.add_argument("--controls", action="store_true", help="Run negative and mutation controls")
    args = parser.parse_args()

    image = NodeImage(ROOT / TARGET_REL)

    if args.write:
        bodies, doc, _compiled = build_all(HARNESS_DIR, image)
        (PACKET_DIR / "bodies.bin").write_bytes(bodies)
        (PACKET_DIR / "records.json").write_text(json.dumps(doc, indent=2) + "\n")
        if args.write_shard:
            write_shard_and_register(bodies, doc)

    bodies, doc = replay_committed(image, PACKET_DIR)
    print(f"node115_sha256={image.sha256}")
    print(f"bodies_sha256={doc['bodies_sha256']} total_bytes={len(bodies)}")
    for rec in doc["records"]:
        c = rec["comparison"]
        u = rec["unwind"]
        print(
            f"twin={rec['key']} va={rec['address']}..{rec['end_hex']} bytes={c['bytes']} "
            f"non_reloc={c['equal_non_relocation_bytes']}/{c['non_relocation_bytes']} "
            f"raw_equal={c['raw_equal_bytes']}/{c['bytes']} relocs={len(rec['relocations'])} "
            f"unwind={u['result']}:{u['record']} fde={u['fde_bytes']} lsda={u['lsda_bytes']}/{u['lsda_sites']}"
        )

    compiled_map = None
    if args.rebuild:
        bodies_a, doc_a, compiled_a = build_all(HARNESS_DIR, image)
        bodies_b, doc_b, _compiled_b = build_all(HARNESS_DIR, image)
        if bodies_a != bodies_b:
            raise ValueError("Non-deterministic rebuild: build A != build B (bodies)")
        if json.dumps(doc_a, sort_keys=True) != json.dumps(doc_b, sort_keys=True):
            raise ValueError("Non-deterministic rebuild: build A != build B (records)")
        if bodies_a != bodies:
            raise ValueError("Rebuilt bodies.bin differs from committed bodies.bin")
        if json.dumps(doc_a, sort_keys=True) != json.dumps(doc, sort_keys=True):
            raise ValueError("Rebuilt records.json differs from committed records.json")
        compiled_map = compiled_a
        print("rebuild_reproducibility=2/2_identical_and_matches_committed")

    if args.controls:
        replay_ctrl = run_replay_controls(image, bodies, doc)
        print(
            "replay_controls="
            + " ".join(f"{k}:{v}" for k, v in sorted(replay_ctrl.items()))
        )
        if compiled_map is not None:
            mut_ctrl = run_compiled_mutation_controls(image, compiled_map)
            print(
                "compiled_controls="
                + " ".join(f"{k}:{v}" for k, v in sorted(mut_ctrl.items()))
            )


if __name__ == "__main__":
    main()
