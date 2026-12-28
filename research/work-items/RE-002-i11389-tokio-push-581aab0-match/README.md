# RE-002-i11389-tokio-push-581aab0-match

Part of #11389. Part of #3926. No gate change.

## Scope & Verified Result

Clean-room `rustc 1.95.0 (59807616e 2026-04-14)` ThinLTO rebuild of Node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) function `0x581aab0..0x581aca9` (`tokio::sync::mpsc::list::Tx<Timed>::push` from vendored `tokio 1.53.1`, consensus's sole unmatched call target), superseding the unmatched 12-byte-diff candidate in `research/work-items/RE-002-node115-p06-tokio-push-arc-string` (preserved verbatim in `prior_candidate` inside `research/byte-windows/dep-p06-tokio-push-arc-string.json`).

| Metric | Prior (`RE-002-p06`) | New (`RE-002-i11389`) |
| --- | ---: | ---: |
| Target extent (`0x581aab0..0x581aca9`) | 505 B | 505 B |
| Rebuilt extent | 505 B | **505 B (+0 B)** |
| Non-relocation byte diffs | 12 (`465 / 477` equal; `472 / 505` raw-equal) | **0** (`477 / 477` non-relocation bytes equal; `484 / 505` raw-equal bytes; `28` relocation bytes across 7 fields) |
| Relocations (unlinked `00000000` placeholders in `bodies.bin`) | 7 | **7** (zero target bytes patched into `bodies.bin`; 1 destination predicted from dynamic/PLT symbol identity (`_Unwind_Resume`), 6 statically resolved from internal `#115` targets including statically linked `_rjem_malloc` via `.got` `R_X86_64_RELATIVE`, recorded as `resolution: target_filled` in `records.json`) |
| `.eh_frame` FDE / `.gcc_except_table` LSDA | unverified (`padding` on prior body) | **`equal`** (`4c33de680d6dde45`, FDE 80 B, LSDA 25 B, 3 call sites, CIE/CFA/LSDA byte-identical) |
| Dual clean offline rebuild (`pass A == pass B`) | n/a | **`35dd12dfe844aa6bcd0c5d569bceb180376086572946898a29a26ba2201bafe5`** |
| Custom LLVM flags | none | **none** (`opt-level=3`, `overflow-checks=true`, `lto="thin"`, `codegen-units=2`, `-C symbol-mangling-version=v0`) |

## Root Cause of the Prior 12-Byte Diff

In the prior candidate (`RE-002-node115-p06-tokio-push-arc-string`), `tokio::sync::mpsc::block::Block<T>::write` was compiled in the same codegen unit as `list::Tx<T>::push` and inlined during Stage 1, causing LLVM to schedule `movups xmm0, [rsi]` ahead of `mov rcx, [rsi+0x10]` (+12 differing non-relocation bytes at `+0x182..+0x18d` and a 4-byte CFA padding mismatch).

With the consensus queue element `Timed { at: Instant, frame: Arc<Vec<u8>> }` compiled under `codegen-units = 2` (`-C symbol-mangling-version=v0`), `Block<Timed>::write` and `Arc<Vec<u8>>::drop_slow` reside in `net.cgu.1` while `Tx<Timed>::push` resides in `net.cgu.0`. ThinLTO Stage-2 inlining of `Block<Timed>::write` schedules `mov rcx, [rsi+0x10]; mov [rdx+rax*8+0x10], rcx` before `movups xmm0, [rsi]` — matching all `477 / 477` non-relocation bytes (`0` diffs), all `7 / 7` relocation fields, and the exact `80 B` FDE / `25 B` LSDA (`4c33de680d6dde45`) with zero custom LLVM flags.

## Relocation Verification (`0x581aab0`)

`bodies.bin` retains unlinked `00000000` object placeholders in all 7 masked 4-byte relocation slots (zero target bytes patched into `bodies.bin`). Every relocation offset, width (4 B), ELF type, addend, and statically decoded target in read-only `artifacts/node/115/hl-node` is verified:

| Offset | Type | Addend | `#115` Target | Section | Resolution | Static Target Detail |
| --- | ---: | ---: | --- | --- | --- | --- |
| `+0x08d` | 9 | `-4` | `0x64df480` | `.got` | `target_filled` | `0x6355830` |
| `+0x1c0` | 9 | `-4` | `0x64df490` | `.got` | `target_filled` | `0x141e251` |
| `+0x1c9` | 2 | `-4` | `0x64b68e0` | `.data.rel.ro` | `target_filled` | `/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/sync/mpsc/block.rs` |
| `+0x1cf` | 9 | `-4` | `0x64df520` | `.got` | `target_filled` | `0x1681da0` |
| `+0x1e7` | 9 | `-4` | `0x64e4cb8` | `.got` | `target_filled` | `0x5a8e7c0` |
| `+0x1ef` | 4 | `-4` | `0x63f0a50` | `.plt` | `predicted` | `.plt` |
| `+0x1f5` | 9 | `-4` | `0x64df4c0` | `.got` | `target_filled` | `0x1680cab` |

## Provenance & Licensing

- Published-crate code (`tokio 1.53.1` MIT, `pin-project-lite 0.2.19` MIT/Apache-2.0) is compiled offline directly from repository-vendored `src/net-utils/vendor/`.
- Harness crates (`harness/app`, `harness/net`, `harness/base`) and `verify.py` are clean-room first-party MIT works (derived from the repository's existing MIT consensus harness `RE-008-node115-traced-link-send`); `harness/jem/src/lib.rs` is the minimal `tikv-jemallocator 0.6.0` `GlobalAlloc` shim (MIT/Apache-2.0; see `THIRD_PARTY_NOTICES.md`).
- `artifacts/node/115/hl-node` was opened strictly read-only for static ELF inspection and never executed.

## Reproduction (100% Offline)

```bash
.venv/bin/python3 -B research/work-items/RE-002-i11389-tokio-push-581aab0-match/verify.py --rebuild --check --self-test
(cd research/work-items/RE-002-i11389-tokio-push-581aab0-match && sha256sum -c MANIFEST.sha256)
```
