// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Stand-in error enum matching the observed node #115 layout (0x70 bytes, align 16, u16 tag).
//! Discriminants 0xaf (DecimalToF64), 0xf0 (Custom), 0x156 (UnknownDex), 0x158 (TooLong),
//! and max tag 0x1a1 (Result::Ok niche 0x1a2) match node #115. Additional drop-bearing
//! variants model the non-inlined drop glue at 0x42320d0 (842 B FDE).

use core::any::Any;

#[repr(u16)]
#[derive(Debug)]
pub enum L1Error {
    Pad([u128; 6]) = 0,
    Msg1(String) = 1,
    List2(Vec<String>) = 2,
    Dyn3(Box<dyn Any + Send>) = 3,
    Msg4(String) = 4,
    List5(Vec<String>) = 5,
    Dyn6(Box<dyn Any + Send>) = 6,
    Msg7(String) = 7,
    List8(Vec<String>) = 8,
    Dyn9(Box<dyn Any + Send>) = 9,
    Msg10(String) = 10,
    List11(Vec<String>) = 11,
    Dyn12(Box<dyn Any + Send>) = 12,
    Msg13(String) = 13,
    List14(Vec<String>) = 14,
    Dyn15(Box<dyn Any + Send>) = 15,
    Msg16(String) = 16,
    List17(Vec<String>) = 17,
    Dyn18(Box<dyn Any + Send>) = 18,
    Msg19(String) = 19,
    List20(Vec<String>) = 20,
    Dyn21(Box<dyn Any + Send>) = 21,
    Msg22(String) = 22,
    List23(Vec<String>) = 23,
    Dyn24(Box<dyn Any + Send>) = 24,
    Msg25(String) = 25,
    List26(Vec<String>) = 26,
    Dyn27(Box<dyn Any + Send>) = 27,
    Msg28(String) = 28,
    List29(Vec<String>) = 29,
    Dyn30(Box<dyn Any + Send>) = 30,
    DecimalToF64 = 0xaf,
    Custom(String) = 0xf0,
    UnknownDex = 0x156,
    TooLong = 0x158,
    Last(String) = 0x1a1,
}

const _: [(); 0x70] = [(); core::mem::size_of::<L1Error>()];
const _: [(); 0x10] = [(); core::mem::align_of::<L1Error>()];
const _: [(); 0x70] = [(); core::mem::size_of::<Result<(), L1Error>>()];
const _: [(); 0x70] = [(); core::mem::size_of::<Result<usize, L1Error>>()];
