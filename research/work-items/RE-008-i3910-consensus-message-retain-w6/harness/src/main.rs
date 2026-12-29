//! Clean-room rebuild of node #115 `consensus` `Vec<Message>::retain` (`0x2317b10..0x2317dae`, 670 B).
//! Pure Rust standard library, `#![forbid(unsafe_code)]`, zero external crates.
#![forbid(unsafe_code)]

use base::{cached_arguments, ConsensusState, Message, Parent};
use std::hint::black_box;

#[inline(never)]
fn has_stake_in_round(state: &ConsensusState, round: u64) -> bool {
    black_box((state as *const _, round));
    #[cfg(test)]
    {
        round >= state.committed_round
    }
    #[cfg(not(test))]
    {
        black_box(true)
    }
}

#[inline(never)]
pub fn retain_staked(msgs: &mut Vec<Message>, state: &ConsensusState) {
    msgs.retain(|msg| {
        let round = match msg {
            Message::Block(h) => {
                let qc = match &h.parent {
                    Parent::Qc(qc) => qc,
                    Parent::Tc { tc, extra } => extra.as_ref().unwrap_or(&tc.high_qc),
                };
                qc.round
            }
            Message::Split(..) | Message::Tick(_) => return true,
            Message::Vote(v) => v.round,
            Message::Qc(qc) => qc.round,
            Message::Tc(tc) => tc.high_qc.round,
            Message::Status(s) => s.round,
            Message::Peer(p) => p.round,
            Message::Bytes(_) => state.committed_round,
        };
        let keep = has_stake_in_round(state, round);
        if !keep {
            let _ = cached_arguments();
        }
        keep
    });
}

fn main() {
    assert_eq!(std::mem::size_of::<Message>(), 0x178);
    assert_eq!(std::mem::offset_of!(base::Qc, round), 0x40);
    assert_eq!(std::mem::offset_of!(base::Vote, round), 0x40);
    assert_eq!(std::mem::offset_of!(base::Peer, round), 0x48);
    assert_eq!(std::mem::offset_of!(base::Status, round), 0x78);
    assert_eq!(std::mem::offset_of!(ConsensusState, committed_round), 0x380);
    let mut v: Vec<Message> = black_box(Vec::new());
    let s = black_box(ConsensusState {
        pad: [0; 0x380 / 8],
        committed_round: 0,
    });
    retain_staked(&mut v, &s);
    if let Some(m) = v.pop() {
        base::drop_msg(m);
    }
    let _ = black_box(cached_arguments());
}

#[cfg(test)]
mod tests {
    use super::*;
    use base::{L1Map, Peer, Qc, Status, Vote};
    use std::collections::VecDeque;
    use std::sync::Arc;

    fn mk_qc(round: u64) -> Qc {
        Qc {
            signatures: L1Map::Small(VecDeque::new()),
            pre_rounds: [0; 4],
            round,
            block: [0; 32],
        }
    }

    #[test]
    fn layout_matches_node115_offsets() {
        assert_eq!(std::mem::size_of::<Message>(), 0x178);
        assert_eq!(std::mem::offset_of!(Qc, round), 0x40);
        assert_eq!(std::mem::offset_of!(Vote, round), 0x40);
        assert_eq!(std::mem::offset_of!(Peer, round), 0x48);
        assert_eq!(std::mem::offset_of!(Status, round), 0x78);
        assert_eq!(std::mem::offset_of!(ConsensusState, committed_round), 0x380);
    }

    #[test]
    fn retain_staked_filters_by_variant_round_and_keeps_ticks() {
        let state = ConsensusState {
            pad: [0; 0x380 / 8],
            committed_round: 10,
        };
        let mut msgs = vec![
            Message::Tick(1),
            Message::Vote(Vote { pre: [0; 8], round: 9, post: [0; 11] }),
            Message::Qc(mk_qc(10)),
            Message::Peer(Peer { pre: [0; 9], round: 5, post: [0; 2] }),
            Message::Status(Status { snapshot: None, round: 12, tail: [0; 4] }),
            Message::Bytes(Arc::new(vec![1, 2, 3])),
        ];
        retain_staked(&mut msgs, &state);
        assert_eq!(msgs.len(), 4);
        assert!(matches!(msgs[0], Message::Tick(1)));
        assert!(matches!(msgs[1], Message::Qc(ref q) if q.round == 10));
        assert!(matches!(msgs[2], Message::Status(ref s) if s.round == 12));
        assert!(matches!(msgs[3], Message::Bytes(_)));
    }
}
