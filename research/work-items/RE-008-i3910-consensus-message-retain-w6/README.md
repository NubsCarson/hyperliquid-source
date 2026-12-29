# RE-008 #3910: Consensus `Vec<Message>::retain` (`0x2317b10`, `670 B`)

Clean-room Rust 1.95.0 rebuild of the previously unregistered node `#115`
(`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
`consensus` FDE `0x2317b10..0x2317dae` (`670 B`). Part of `#3910`. No gate change.

## Scope and Denominator

- Static analysis only; captured binaries are never executed.
- `research/work-items/RE-008-node115-consensus-binary-inventory/open.tsv` lists
  `41` consensus open FDEs (`193,991 B`); this packet closes `1` FDE
  (`0x2317b10..0x2317dae`, `670 B`) with `0` overlap across all `2,091`
  registered shards and open PRs.
- Harness (`harness/`) is `#![forbid(unsafe_code)]`, pure Rust standard library
  with `0` external `registry+` crates in `harness/Cargo.lock`, compiled offline
  under stock `rustc 1.95.0` ThinLTO (`opt-level = 3`, `overflow-checks = true`,
  `lto = "thin"`, `codegen-units = 16`).

## Recovered Behavior and Layout

- `Vec<Message>::retain` over the 9-variant `0x178`-byte (`376 B`) consensus
  `Message` enum (`Block(Header)`, `Split(Arc<Body>, Arc<Vec<Row>>)`, `Vote`,
  `Qc`, `Tc`, `Status`, `Peer`, `Bytes`, `Tick(u64)`), extracting the round from
  each variant (`Qc.round` at `+0x40`, `Vote.round` at `+0x40`, `Peer.round` at
  `+0x48`, `Status.round` at `+0x78`, `Bytes` -> `ConsensusState.committed_round`
  at `+0x380`, `Block` -> `Parent::Qc(qc)` or `Parent::Tc { tc, extra }`
  selecting `extra.as_ref().unwrap_or(&tc.high_qc)`), keeping `Split` and `Tick`
  unconditionally, filtering other variants via `has_stake_in_round` (`0x2e11140`),
  and consulting `base::cached_arguments` (`0x1560a40` / `ARGUMENTS` `LazyLock`
  at `0x64f01c0`..`0x64f01d8`) on dropped entries before calling
  `drop_in_place::<Message>` (`0x230bc90`).

## Verification Summary

| Metric | Value |
| --- | --- |
| Window VA | `0x2317b10..0x2317dae` (`670 B`) |
| Non-relocation bytes equal | `606 / 606` (`0` diffs, `relocation_qualified = true`) |
| Relocation slots | `16` (`64 B`, unlinked `00000000` placeholders in `bodies.bin`, all 16 `#115` destinations audited) |
| Jump tables verified | `2` (`0x5ea6cc` and `0x5ea6f0`, `9` entries each targeting exact FDE offsets) |
| Unwind (`.eh_frame` + LSDA) | `equal` (`record = 8e6bab9973d164f5`, `fde_bytes = 80`, `lsda_bytes = 44`) |
| Dual clean offline rebuilds | `pass_a == pass_b` (`sha256 = 28269daf075bc81d782cdb5578b7e7a09d3836588d54ac804410545f202fc1fd`) |
| External registry crates | `0` |

## Reproduction Commands

Run from repository root:

```sh
(cd research/work-items/RE-008-i3910-consensus-message-retain-w6 && sha256sum -c MANIFEST.sha256)
CARGO_TARGET_DIR="$(mktemp -d)" cargo +1.95.0 test --manifest-path research/work-items/RE-008-i3910-consensus-message-retain-w6/harness/Cargo.toml --offline --locked -j 2
.venv/bin/python3 -B research/work-items/RE-008-i3910-consensus-message-retain-w6/verify.py --rebuild --check --self-test
.venv/bin/python3 -B -m unittest -v tests/test_consensus_message_retain_w6_115.py
```

## Limits

- `has_stake_in_round`, `drop_in_place::<Message>`, and `base::cached_arguments`
  are stand-in ABI models preserving exact call signatures, field offsets, and
  `LazyLock` access patterns; their internal implementations remain outside this
  `670 B` window.
- `bodies.bin` stores the unlinked compiler `.rcgu.o` bytes verbatim with zero
  target binary bytes patched into relocation slots; relocation destinations are
  verified separately in `records.json`.
