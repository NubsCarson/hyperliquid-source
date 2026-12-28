// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Clean-room offline Rust 1.95.0 reconstruction of `Exchange<A>::set_funding_params`
//! for Linux x86-64 node #115:
//! - Default build (`SimAux` only): 0x2c43530 (single `switch.table` user -> 32-bit PC-relative table)
//! - `--features live` (`SimAux` + `LiveAux`): 0x55a47f0 (`SimAux`) and 0x55a51b0 (`LiveAux`),
//!   sharing a 64-bit `.data.rel.ro` pointer table.
//! Compiled for static object inspection only; never executed.

#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

use base_l1map::L1Map;
use ext::*;
use std::hint::black_box;

/// Stand-in for `IndexMap<Perp, f64>` (`0x48` bytes).
#[repr(C)]
pub struct FloatMap {
    pub raw: [u8; 0x48],
}

impl FloatMap {
    /// Stand-in for `IndexMap::insert_full` (node #115: 0x2b6d730 / 0x4ef2750).
    #[inline(never)]
    pub fn insert_full(&mut self, key: usize, val: f64) -> (usize, Option<f64>) {
        if black_box(false) {
            panic!("stand-in insert_full");
        }
        black_box((self, key, val));
        black_box((0, None))
    }

    #[inline(always)]
    pub fn insert(&mut self, key: usize, val: f64) -> Option<f64> {
        self.insert_full(key, val).1
    }
}

/// Stand-in for the 0x200-byte per-dex funding table row (three 0x48-byte maps at +0x60/+0xa8/+0xf0).
#[repr(C)]
pub struct PerpDex {
    pub head: [u8; 0x60],
    pub multipliers: FloatMap,
    pub interest_rates: FloatMap,
    pub clamps: FloatMap,
    pub tail: [u8; 0x200 - 0x60 - 3 * 0x48],
}

const _: [(); 0x200] = [(); core::mem::size_of::<PerpDex>()];

#[repr(C)]
pub struct PerpDexs(pub Vec<PerpDex>);

impl PerpDexs {
    /// Mirrors `l1/src/dex_registry/perp_dex.rs:34:33`: panics with `L1Error::UnknownDex` (0x156)
    /// when `pdi` is out of range, and drops the unused error value on the happy path.
    #[inline]
    pub fn get_mut(&mut self, pdi: usize) -> &mut PerpDex {
        self.0.get_mut(pdi).ok_or(L1Error::UnknownDex).unwrap()
    }
}

pub mod parse_mod {
    use super::*;

    /// Parses decimal text to `f64`, mapping `None` to `L1Error::DecimalToF64` (0xaf).
    /// Separate module (`codegen-units = 16`) + `String::new()` defers inlining to ThinLTO
    /// while sharing the single `drop_in_place<L1Error>` symbol across all three call sites.
    pub fn parse_f64(s: &str) -> Result<f64, L1Error> {
        let _keep = String::new();
        let dec = parse_decimal(s)?;
        decimal_to_f64(&dec).ok_or(L1Error::DecimalToF64)
    }

    #[inline(never)]
    pub fn touch_drop_a(e: L1Error) {
        drop(e);
    }

    #[inline(never)]
    pub fn touch_drop_b(e: L1Error) {
        drop(e);
    }
}

pub struct SimAux;

#[repr(C)]
pub struct LiveAux(pub [u8; 0xb70]);

/// Stand-in `Exchange<A>` layout placing `perp_dexs` at `+0x3ac0` (`SimAux`) and `+0x4630` (`LiveAux`).
#[repr(C)]
pub struct Exchange<A> {
    pub head: [u8; 0x7c0],
    pub aux: A,
    pub mid: [u8; 0x3ac0 - 0x7c0],
    pub perp_dexs: PerpDexs,
    pub tail: [u8; 0x100],
}

impl<A> Exchange<A> {
    /// Stand-in for `Exchange<A>::coin_to_perp` (node #115: 0x2c4faf0 / 0x55bd190 / 0x55bd370).
    /// Reads `self` without capturing the pointer so LICM hoists `self.perp_dexs` out of Loop 2,
    /// and retains a panic edge matching the unwind call-site table.
    #[inline(never)]
    pub fn coin_to_perp(&self, coin: &Unval<String>) -> Result<usize, L1Error> {
        if black_box(false) {
            panic!("stand-in coin_to_perp");
        }
        black_box(coin);
        let mut h = self.perp_dexs.0.len();
        for &b in &self.head {
            h = h.wrapping_add(b as usize);
        }
        if black_box(h) == 7 {
            return Err(black_box(L1Error::Custom(String::new())));
        }
        Ok(black_box(h))
    }

    #[inline(never)]
    pub fn set_funding_params(
        &mut self,
        field: FundingField,
        raw: L1Map<Unval<String>, Unval<String>>,
    ) -> Result<(), L1Error> {
        let mut parsed: Vec<(usize, f64)> = Vec::new();
        for (coin, val_raw) in raw {
            let val_s = val_raw.validate()?;
            let val = parse_mod::parse_f64(val_s)?;
            if !field.is_valid_value(val) {
                let name = match field {
                    FundingField::Multiplier => "multiplier",
                    FundingField::InterestRate => "interest rate",
                    FundingField::Clamp => "clamp",
                };
                return Err(L1Error::Custom(format!("Invalid funding {name}")));
            }
            let perp = self.coin_to_perp(&coin)?;
            parsed.push((perp, val));
        }
        for (perp, val) in parsed {
            let pdi = perp / 10_000;
            let dex = self.perp_dexs.get_mut(pdi);
            let map = match field {
                FundingField::Multiplier => &mut dex.multipliers,
                FundingField::InterestRate => &mut dex.interest_rates,
                FundingField::Clamp => &mut dex.clamps,
            };
            map.insert(perp, val);
        }
        Ok(())
    }
}

#[inline(never)]
pub fn main_touch_drop_a(e: L1Error) {
    drop(e);
}

#[inline(never)]
pub fn main_touch_drop_b(e: L1Error) {
    drop(e);
}

pub fn get<T>(x: usize) -> T {
    let mut v: Vec<T> = black_box(Vec::new());
    v.swap_remove(x)
}

#[inline(never)]
pub fn run_sim(
    ex: &mut Exchange<SimAux>,
    field: FundingField,
    raw: L1Map<Unval<String>, Unval<String>>,
) -> Result<(), L1Error> {
    ex.set_funding_params(field, raw)
}

#[cfg(feature = "live")]
#[inline(never)]
pub fn run_live(
    ex: &mut Exchange<LiveAux>,
    field: FundingField,
    raw: L1Map<Unval<String>, Unval<String>>,
) -> Result<(), L1Error> {
    ex.set_funding_params(field, raw)
}

fn main() {
    let n = std::env::args().count();
    let _ = black_box(run_sim(
        &mut get::<Vec<Exchange<SimAux>>>(n)[0],
        get(n),
        get(n),
    ));
    #[cfg(feature = "live")]
    let _ = black_box(run_live(
        &mut get::<Vec<Exchange<LiveAux>>>(n)[0],
        get(n),
        get(n),
    ));
    main_touch_drop_a(get(n));
    main_touch_drop_b(get(n));
    parse_mod::touch_drop_a(get(n));
    parse_mod::touch_drop_b(get(n));
}
