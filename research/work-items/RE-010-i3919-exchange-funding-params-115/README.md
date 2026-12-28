# RE-010 #3919: `Exchange<A>::set_funding_params` Trio on Node #115

## Scope

Clean-room offline Rust 1.95.0 (`x86_64-unknown-linux-gnu`) reconstruction and byte/unwind/relocation verification of the three `Exchange<A>::set_funding_params` FDE windows (`2,496 B` each, **7,488 B** total) in Linux x86-64 node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`):

| Twin | `.text` VA Range | Extent | `Exchange<A>` Layout (`perp_dexs`) | Switch Table Form | Unwind Digest (FDE / LSDA / Sites) | Inbound Caller & 3 Call Sites (`InterestRate=1`, `Clamp=2`, `Multiplier=0`) |
| --- | --- | ---: | --- | --- | --- | --- |
| `sim1` | `0x2c43530..0x2c43ef0` | 2,496 B | `SimAux` (`+0x3ac0`) | 32-bit PC-relative `.rodata` (`0x60f988`) | `3feea7a0edd0897f` (`84 B` / `93 B` / `14`) | `0x2c47660` (`+0x16bd`, `+0x227d`, `+0x23f9`) |
| `sim2` | `0x55a47f0..0x55a51b0` | 2,496 B | `SimAux` (`+0x3ac0`) | 64-bit `.data.rel.ro` (`0x64ab928`) | `96fa67309b2aae0c` (`84 B` / `93 B` / `14`) | `0x55b2720` (`+0x16bd`, `+0x227d`, `+0x23f9`) |
| `live` | `0x55a51b0..0x55a5b70` | 2,496 B | `LiveAux` (`+0x4630`, `+0xb70`) | 64-bit `.data.rel.ro` (`0x64ab928`) | `96fa67309b2aae0c` (`84 B` / `93 B` / `14`) | `0x55aca20` (`+0x16bd`, `+0x227d`, `+0x23f9`) |

All three windows match node #115 across **2,312 / 2,312 non-relocation bytes** (`0` non-relocation diffs), **46 / 46 relocation fields** (138 total), exact `.eh_frame` FDE + `.gcc_except_table` LSDA unwind programs (`equal` via `tools/unwind_compare_115.py`), and exact `.rodata` / `.data.rel.ro` lookup tables, format template, panic message, and `Debug` vtable layout.

This packet measures only these three functions; it does not claim whole-module `exchange` equivalence (`exchange.gates.identity` remains `false`).

## Observed Function Semantics

Given `(&mut self, field: FundingField, raw: L1Map<Unval<String>, Unval<String>>) -> Result<(), L1Error>`:

1. Allocates `parsed: Vec<(usize, f64)> = Vec::new()` and iterates `(coin, val_raw)` from `raw` (`L1MapIntoIter`: `Small(VecDeque)` / `Large(BTreeMap)`).
2. Validates `val_raw.len() <= 100`, otherwise returning `Err(L1Error::TooLong)` (discriminant `0x158`).
3. Parses decimal text via `parse_decimal` -> `Decimal::to_f64`, mapping `None` to `Err(L1Error::DecimalToF64)` (discriminant `0xaf`).
4. Bounds-checks `val` against `(hi, lo)` (upper bound checked before lower bound):
   - `FundingField::Multiplier (0)`: `[0.0, 10.0]` (`"multiplier"`)
   - `FundingField::InterestRate (1)`: `[-0.01, 0.01]` (`"interest rate"`)
   - `FundingField::Clamp (2)`: `[0.0, 0.01]` (`"clamp"`)
   Out-of-range values return `Err(L1Error::Custom(format!("Invalid funding {name}")))` (discriminant `0xf0`, template `b"\x10Invalid funding \xc0\x00"`).
5. Resolves `perp = self.coin_to_perp(&coin)?` and pushes `(perp, val)` to `parsed`.
6. In the second loop, computes `pdi = perp / 10_000`, fetches `self.perp_dexs.get_mut(pdi)` (which unwraps `.ok_or(L1Error::UnknownDex)` with discriminant `0x156`, panic location `l1/src/dex_registry/perp_dex.rs:34:33` in node #115), selects the `0x48`-byte map at `+0x60` (`multipliers`), `+0xa8` (`interest_rates`), or `+0xf0` (`clamps`) inside the `0x200`-byte `PerpDex` entry, and calls `insert_full(perp, val)`.

## Explicit Disclosure of Stand-Ins and Build Configuration

Every stand-in and build device in `harness/` is intentionally narrow and explicitly disclosed here:

- **Offline workspace (`harness/Cargo.toml`, `harness/Cargo.lock`)**: Five local crates (`jem_abi`, `base_l1map`, `l1err`, `ext`, `exch`) with **zero external registry dependencies** (`0` `registry+` entries in `Cargo.lock`). All four first-party crates carry `#![forbid(unsafe_code)]`; `jem_abi` is the minimal `GlobalAlloc` FFI shim declaring `_rjem_sdallocx` (matching node #115 GOT slot `0x64df4a0 -> 0x635de30`).
- **Build options**: `cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu` with `RUSTFLAGS="-C relocation-model=pic"`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 16` (`1` for `jem_abi`/`base_l1map`/`l1err`, `256` for `ext`), `-C save-temps`, no `-Z` flags, no `RUSTC_BOOTSTRAP`, no inline assembly, and no copied target bytes.
- **Two compilation profiles (`sim_only` vs `--features live`)**: In LLVM's `RelLookupTableConverterPass`, a single-user `switch.table` of string pointers under PIC lowers to a 32-bit PC-relative `.rodata` table (`0x2c43530` / `0x60f988`), whereas a shared multi-user `switch.table` across `SimAux` and `LiveAux` lowers to a 64-bit `.data.rel.ro` pointer table (`0x55a47f0` & `0x55a51b0` / `0x64ab928`). Building `exch` without `live` reproduces `0x2c43530`; building with `--features live` reproduces both `0x55a47f0` and `0x55a51b0`.
- **Stand-in domain types and callees**:
  - `L1Error` (`l1err/src/lib.rs`): layout stand-in matching the observed size (`0x70`), alignment (`0x10`), non-trivial drop glue, and the four live discriminants (`0xaf`, `0xf0`, `0x156`, `0x158`); the 30 numbered padding variants replicate drop-glue size so `drop_in_place<L1Error>` remains outlined.
  - `parse_decimal`, `decimal_to_f64` (`ext/src/lib.rs`), `Exchange<A>::coin_to_perp`, and `FloatMap::insert_full` (`exch/src/main.rs`): `#[inline(never)]` stand-ins with `black_box(false)` panic guards so LLVM preserves their unwind call-site edges (`invoke`) without inferring `nounwind`, and without capturing `&self` in `coin_to_perp`.
  - `PerpDex` (`0x200` B), `FloatMap` (`0x48` B), `Exchange<SimAux>` (`perp_dexs` at `+0x3ac0`), and `Exchange<LiveAux>` (`LiveAux([u8; 0xb70])`, `perp_dexs` at `+0x4630`): layout stand-ins reproducing the exact observed field offsets.
  - **ThinLTO / CGU boundary helpers**: `let _keep = String::new();` in `Unval::validate`, `FundingField::is_valid_value`, and `parse_mod::parse_f64` defers cross-crate/cross-module MIR inlining to LLVM ThinLTO (after `SimplifyCFG` emits the `.rodata` f64 tables); `ext::touch_vec_push` shares `RawVec::grow_one` across crates (emitting a GOT call matching `0x64e6590 -> 0x43bbbf0`); `main_touch_drop_{a,b}` and `parse_mod::touch_drop_{a,b}` keep all three `drop_in_place<L1Error>` call sites bound to the same Rust monomorphization symbol hash (ThinLTO appends `.llvm.<hash>` to the copy internalized from `parse_mod`'s CGU before linker ICF merges them to `0x42320d0` in node #115).
  - **Panic `Location` filename/line/col**: In the compiled harness, `unwrap()` records `exch/src/main.rs` (`verify.py` verifies the pointer, length, line, and column in the compiled object and independently verifies `l1/src/dex_registry/perp_dex.rs:34:33` at node #115 `0x6483e20`).

## Verification & Controls

```sh
python3 -B research/work-items/RE-010-i3919-exchange-funding-params-115/verify.py --rebuild --controls
```

- **Reproducibility**: Two clean offline builds into fresh target directories produce byte-identical `bodies.bin` and `records.json`, matching committed artifacts.
- **Replay controls**: Exhaustive single-byte flips at all `2,312 × 3 = 6,936` non-relocation offsets, extent truncation/extension, relocation drop/shift/kind corruption, all 6 cross-twin body swaps, unwind record tamper, GOT slot tamper, and Git LFS stub rejection.
- **Compiled mutation controls**: Mutating `LiveAux` (`0xb70 -> 0xb78`) breaks `0x55a51b0` while `0x55a47f0` continues to match; mutating `FundingField::Multiplier` upper bound (`10.0 -> 11.0`) is caught by the `.rodata` f64 table check; corrupting compiled `.eh_frame` or `.gcc_except_table` bytes is caught by `unwind_compare_115`.
