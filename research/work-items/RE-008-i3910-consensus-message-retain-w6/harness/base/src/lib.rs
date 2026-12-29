//! Clean-room layout and argument-cache stand-in for node #115 `consensus`
//! `Vec<Message>::retain` at `0x2317b10` (RE-008, Part of #3910).
//! Pure Rust standard library, `#![forbid(unsafe_code)]`, zero external crates.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
use std::sync::{Arc, LazyLock};

static ARGUMENTS: LazyLock<String> = LazyLock::new(from_env);

#[inline(never)]
fn from_env() -> String {
    black_box(String::new())
}

pub fn cached_arguments() -> &'static str {
    &ARGUMENTS
}

pub type Bytes = Arc<Vec<u8>>;
pub type Address = [u8; 20];
pub type Digest = [u8; 32];

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub struct Signature {
    pub r: [u64; 4],
    pub s: [u64; 4],
    pub v: u8,
}

pub struct TimeoutSignature {
    pub round: u64,
    pub signature: Signature,
}

#[repr(C)]
pub struct Qc {
    pub signatures: L1Map<Address, Signature>,
    pub pre_rounds: [u64; 4],
    pub round: u64,
    pub block: Digest,
}

#[repr(C)]
pub struct Tc {
    pub high_qc: Qc,
    pub signatures: L1Map<Address, TimeoutSignature>,
    pub round: u64,
}

pub enum Parent {
    Qc(Qc),
    Tc { tc: Tc, extra: Option<Qc> },
}

#[repr(C)]
pub struct Header {
    pub transactions: Vec<Digest>,
    pub parent: Parent,
    pub fixed: [u64; 13],
}

#[repr(C)]
pub struct Certified {
    pub header: Header,
    pub qc: Qc,
}

#[repr(C)]
pub struct Body {
    pub header: Header,
    pub certified: Option<Certified>,
}

#[repr(C)]
pub struct Row {
    pub key: [u64; 4],
    pub data: Bytes,
}

pub struct Weight(pub u64);

pub struct Stakes {
    pub weights: L1Map<Address, Weight>,
    pub jailed: BTreeSet<Address>,
}

pub struct SnapshotInner {
    pub stakes: Option<Stakes>,
    pub peers: Option<BTreeSet<Address>>,
}

pub struct Snapshot {
    pub inner: SnapshotInner,
    pub rounds: L1Map<Address, u64>,
}

#[repr(C)]
pub struct Status {
    pub snapshot: Option<Snapshot>,
    pub round: u64,
    pub tail: [u64; 4],
}

#[repr(C)]
pub struct Vote {
    pub pre: [u64; 8],
    pub round: u64,
    pub post: [u64; 11],
}

#[repr(C)]
pub struct Peer {
    pub pre: [u64; 9],
    pub round: u64,
    pub post: [u64; 2],
}

pub enum Message {
    Block(Header),
    Split(Arc<Body>, Arc<Vec<Row>>),
    Vote(Vote),
    Qc(Qc),
    Tc(Tc),
    Status(Status),
    Peer(Peer),
    Bytes(Bytes),
    Tick(u64),
}

#[repr(C)]
pub struct ConsensusState {
    pub pad: [u64; 0x380 / 8],
    pub committed_round: u64,
}

#[inline(never)]
pub fn drop_msg(m: Message) {
    black_box(m);
}
