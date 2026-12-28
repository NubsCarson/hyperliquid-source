// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
#![allow(dead_code)]
//! External-crate stand-ins and helpers for `Exchange<A>::set_funding_params` on node #115.
//! Compiled with `codegen-units = 256` to match cross-crate / ThinLTO inlining boundaries.

pub use l1err::L1Error;
use std::hint::black_box;

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Unval<T>(pub T);

impl Unval<String> {
    /// Rejects strings longer than 100 bytes with `L1Error::TooLong` (0x158).
    /// The empty `String::new()` prevents cross-crate MIR inlining so LLVM inlines at ThinLTO.
    pub fn validate(&self) -> Result<&String, L1Error> {
        let _keep = String::new();
        if self.0.len() <= 100 {
            Ok(&self.0)
        } else {
            Err(L1Error::TooLong)
        }
    }
}

#[derive(Copy, Clone)]
pub struct Decimal(pub u32, pub u32, pub u32, pub u32);

/// Stand-in for `parse_decimal` (node #115 GOT -> 0x43099f0).
#[inline(never)]
pub fn parse_decimal(s: &str) -> Result<Decimal, L1Error> {
    if black_box(false) {
        panic!("stand-in parse_decimal");
    }
    black_box(s);
    if black_box(s.len()) == 7 {
        return Err(black_box(L1Error::Custom(String::new())));
    }
    Ok(black_box(Decimal(0, 0, 0, 0)))
}

/// Stand-in for `Decimal::to_f64` (node #115 GOT -> 0x5c44b40).
#[inline(never)]
pub fn decimal_to_f64(d: &Decimal) -> Option<f64> {
    if black_box(false) {
        panic!("stand-in decimal_to_f64");
    }
    black_box(d);
    black_box(Some(1.0))
}

/// Shares `RawVec<(usize, f64)>::grow_one` across crates (node #115 GOT -> 0x43bbbf0).
#[inline(never)]
pub fn touch_vec_push(v: &mut Vec<(usize, f64)>, item: (usize, f64)) {
    v.push(item);
}

#[derive(Copy, Clone)]
#[repr(u8)]
pub enum FundingField {
    Multiplier = 0,
    InterestRate = 1,
    Clamp = 2,
}

impl FundingField {
    /// Checks whether `val` lies within the permitted `[lo, hi]` interval for this funding field.
    /// Upper bound is checked before lower bound; `String::new()` defers inlining to ThinLTO
    /// after `SimplifyCFG` lowers the `match` to `.rodata` f64 lookup tables.
    pub fn is_valid_value(self, val: f64) -> bool {
        let _keep = String::new();
        let (hi, lo) = match self {
            Self::Multiplier => (10.0, 0.0),
            Self::InterestRate => (0.01, -0.01),
            Self::Clamp => (0.01, 0.0),
        };
        val <= hi && val >= lo
    }
}
