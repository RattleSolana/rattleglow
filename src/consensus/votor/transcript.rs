// Copyright (c) Rattleglow contributors
// SPDX-License-Identifier: Apache-2.0

//! A text form of Votor's inputs and effects, for testing another implementation of
//! [`VotorCore`] against this one.
//!
//! A transcript is a stream of lines. Its input says what happens to Votor: `run` starts a
//! run with a new [`VotorCore`], and each other line is one event, followed, after ` | `, by
//! the signer's answers to the votes Votor casts while handling it, in order: `y` when the
//! signer signs and `n` when it refuses. A vote cast after the answers run out is signed. Its
//! output says what Votor did: `run` again at the start of each run, then one line for each
//! vote or approval cast (signed or not) and each call to set timeouts, in order.
//!
//! [`replay`] gives the output of this implementation for any input, and the exhaustive
//! checks record a transcript of every run (see `exhaustive.rs`). Another implementation
//! that reads the same input and writes the same output decided exactly as this one did.
//!
//! Slots are numbers, and a hash is the one byte that all 32 of its bytes are: `0` for the
//! genesis block and `1` and up for the candidate blocks of the exhaustive checks.
//!
//! | Event | Line |
//! |---|---|
//! | [`BlockstoreEvent::Block`] | `block SLOT HASH PARENT_SLOT PARENT_HASH` |
//! | [`BlockstoreEvent::FirstShred`] | `first_shred SLOT` |
//! | [`BlockstoreEvent::InvalidBlock`] | `invalid_block SLOT` |
//! | [`PoolEvent::ParentReady`] | `parent_ready SLOT PARENT_SLOT PARENT_HASH` |
//! | [`PoolEvent::SafeToNotar`] | `safe_to_notar SLOT HASH` |
//! | [`PoolEvent::SafeToSkip`] | `safe_to_skip SLOT` |
//! | [`PoolEvent::WeakCert`] | `cert SLOT notar HASH`, `cert SLOT notar_fallback HASH`, `cert SLOT skip`, `cert SLOT fast_final HASH` or `cert SLOT final` |
//! | [`PoolEvent::Approve`] | `approve SLOT notar HASH`, `approve SLOT notar_fallback HASH` or `approve SLOT skip` |
//! | [`PoolEvent::Standstill`] | `standstill SLOT` (Votor ignores its votes and approvals) |
//! | [`Timeout::Timeout`] | `timeout SLOT` |
//! | [`Timeout::CrashedLeader`] | `crashed_leader SLOT` |
//!
//! | Effect | Line |
//! |---|---|
//! | [`Intent::Notar`] | `notar SLOT HASH` |
//! | [`Intent::Skip`] | `skip SLOT` |
//! | [`Intent::Final`] | `final SLOT` |
//! | [`Intent::NotarFallback`] | `notar_fallback SLOT HASH` |
//! | [`Intent::SkipFallback`] | `skip_fallback SLOT` |
//! | [`Intent::Approve`] | `approve SLOT notar HASH`, `approve SLOT notar_fallback HASH` or `approve SLOT skip` |
//! | [`Effects::set_timeouts`] | `timeouts SLOT` |

use std::collections::VecDeque;
use std::fmt::Write as _;

use super::logic::{Effects, Intent, Timeout, VotorCore};
use crate::consensus::blockstore::{BlockInfo, BlockstoreEvent};
use crate::consensus::pool::PoolEvent;
use crate::consensus::{ApprovalKind, CertKind};
use crate::crypto::Hash;
use crate::crypto::merkle::BlockHash;
use crate::{BlockId, Slot};

/// One input to [`VotorCore`].
#[derive(Clone, Debug)]
pub(super) enum Event {
    Pool(PoolEvent),
    Blockstore(BlockstoreEvent),
    Timeout(Timeout),
}

impl Event {
    /// Hands this event to `votor`.
    pub(super) fn apply(self, votor: &mut VotorCore, fx: &mut impl Effects) {
        match self {
            Self::Pool(event) => votor.handle_pool_event(event, fx),
            Self::Blockstore(event) => votor.handle_blockstore_event(event, fx),
            Self::Timeout(event) => votor.handle_timeout(event, fx),
        }
    }

    /// Returns this event's line, without the signer's answers.
    pub(super) fn encode(&self) -> String {
        match self {
            Self::Blockstore(BlockstoreEvent::Block { slot, block_info }) => {
                let (parent_slot, parent_hash) = &block_info.parent;
                format!(
                    "block {slot} {} {parent_slot} {}",
                    hash_token(&block_info.hash),
                    hash_token(parent_hash)
                )
            }
            Self::Blockstore(BlockstoreEvent::FirstShred(slot)) => format!("first_shred {slot}"),
            Self::Blockstore(BlockstoreEvent::InvalidBlock(slot)) => {
                format!("invalid_block {slot}")
            }
            Self::Pool(PoolEvent::ParentReady { slot, parent }) => {
                format!("parent_ready {slot} {}", block_tokens(parent))
            }
            Self::Pool(PoolEvent::SafeToNotar(block)) => {
                format!("safe_to_notar {}", block_tokens(block))
            }
            Self::Pool(PoolEvent::SafeToSkip(slot)) => format!("safe_to_skip {slot}"),
            Self::Pool(PoolEvent::WeakCert(slot, kind)) => {
                let kind = match kind {
                    CertKind::Notar(hash) => format!("notar {}", hash_token(hash)),
                    CertKind::NotarFallback(hash) => {
                        format!("notar_fallback {}", hash_token(hash))
                    }
                    CertKind::Skip => "skip".to_owned(),
                    CertKind::FastFinal(hash) => format!("fast_final {}", hash_token(hash)),
                    CertKind::Final => "final".to_owned(),
                };
                format!("cert {slot} {kind}")
            }
            Self::Pool(PoolEvent::Approve(slot, kind)) => approval_line(*slot, kind),
            Self::Pool(PoolEvent::Standstill(slot, ..)) => format!("standstill {slot}"),
            Self::Timeout(Timeout::Timeout(slot)) => format!("timeout {slot}"),
            Self::Timeout(Timeout::CrashedLeader(slot)) => format!("crashed_leader {slot}"),
        }
    }

    /// Reads an event from its line, without the signer's answers.
    ///
    /// # Panics
    ///
    /// Panics if `line` is not an event's line.
    pub(super) fn decode(line: &str) -> Self {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let slot = |i: usize| Slot::new(number(tokens[i]));
        let hash = |i: usize| hash_of(tokens[i]);
        let block = |i: usize| -> BlockId { (slot(i), hash(i + 1)) };
        match tokens.as_slice() {
            ["block", _, _, _, _] => Self::Blockstore(BlockstoreEvent::Block {
                slot: slot(1),
                block_info: BlockInfo {
                    hash: hash(2),
                    parent: block(3),
                },
            }),
            ["first_shred", _] => Self::Blockstore(BlockstoreEvent::FirstShred(slot(1))),
            ["invalid_block", _] => Self::Blockstore(BlockstoreEvent::InvalidBlock(slot(1))),
            ["parent_ready", _, _, _] => Self::Pool(PoolEvent::ParentReady {
                slot: slot(1),
                parent: block(2),
            }),
            ["safe_to_notar", _, _] => Self::Pool(PoolEvent::SafeToNotar(block(1))),
            ["safe_to_skip", _] => Self::Pool(PoolEvent::SafeToSkip(slot(1))),
            ["cert", _, "notar", _] => {
                Self::Pool(PoolEvent::WeakCert(slot(1), CertKind::Notar(hash(3))))
            }
            ["cert", _, "notar_fallback", _] => Self::Pool(PoolEvent::WeakCert(
                slot(1),
                CertKind::NotarFallback(hash(3)),
            )),
            ["cert", _, "skip"] => Self::Pool(PoolEvent::WeakCert(slot(1), CertKind::Skip)),
            ["cert", _, "fast_final", _] => {
                Self::Pool(PoolEvent::WeakCert(slot(1), CertKind::FastFinal(hash(3))))
            }
            ["cert", _, "final"] => Self::Pool(PoolEvent::WeakCert(slot(1), CertKind::Final)),
            ["approve", _, "notar", _] => {
                Self::Pool(PoolEvent::Approve(slot(1), ApprovalKind::Notar(hash(3))))
            }
            ["approve", _, "notar_fallback", _] => Self::Pool(PoolEvent::Approve(
                slot(1),
                ApprovalKind::NotarFallback(hash(3)),
            )),
            ["approve", _, "skip"] => Self::Pool(PoolEvent::Approve(slot(1), ApprovalKind::Skip)),
            ["standstill", _] => Self::Pool(PoolEvent::Standstill(slot(1), Vec::new(), Vec::new())),
            ["timeout", _] => Self::Timeout(Timeout::Timeout(slot(1))),
            ["crashed_leader", _] => Self::Timeout(Timeout::CrashedLeader(slot(1))),
            _ => panic!("not an event: {line:?}"),
        }
    }
}

/// Returns the line of a vote or approval that Votor cast.
pub(super) fn intent_line(intent: &Intent) -> String {
    match intent {
        Intent::Notar(slot, hash) => format!("notar {slot} {}", hash_token(hash)),
        Intent::Skip(slot) => format!("skip {slot}"),
        Intent::Final(slot) => format!("final {slot}"),
        Intent::NotarFallback(slot, hash) => {
            format!("notar_fallback {slot} {}", hash_token(hash))
        }
        Intent::SkipFallback(slot) => format!("skip_fallback {slot}"),
        Intent::Approve(slot, kind) => approval_line(*slot, kind),
    }
}

/// Returns the line of a call to set the timeouts of the window starting at `window`.
pub(super) fn timeouts_line(window: Slot) -> String {
    format!("timeouts {window}")
}

/// Returns the token of the signer's answer: `y` if it signed and `n` if it refused.
pub(super) const fn answer_token(signed: bool) -> &'static str {
    if signed { "y" } else { "n" }
}

/// Runs this implementation of Votor on a transcript's input and returns its output.
///
/// # Panics
///
/// Panics if `input` is not a transcript's input.
pub(super) fn replay(input: &str) -> String {
    let mut fx = Scripted::default();
    let mut votor = None;
    for line in input.lines().filter(|line| !line.trim().is_empty()) {
        if line.trim() == "run" {
            votor = Some(VotorCore::new());
            fx.output.push_str("run\n");
            continue;
        }
        let votor = votor.as_mut().expect("an event before the first `run`");
        let (event, answers) = line.split_once(" | ").unwrap_or((line, ""));
        fx.answers = answers
            .split_whitespace()
            .map(|answer| match answer {
                "y" => true,
                "n" => false,
                _ => panic!("not an answer: {answer:?}"),
            })
            .collect();
        Event::decode(event).apply(votor, &mut fx);
    }
    fx.output
}

/// A signer that answers as the transcript says, and records Votor's effects.
#[derive(Default)]
struct Scripted {
    /// The answers left for the current event.
    answers: VecDeque<bool>,
    /// The output so far.
    output: String,
}

impl Effects for Scripted {
    fn cast(&mut self, intent: Intent) -> bool {
        writeln!(self.output, "{}", intent_line(&intent)).expect("writing to a String");
        self.answers.pop_front().unwrap_or(true)
    }

    fn set_timeouts(&mut self, window: Slot) {
        writeln!(self.output, "{}", timeouts_line(window)).expect("writing to a String");
    }
}

/// Returns the line of an approval of `kind` in `slot`.
fn approval_line(slot: Slot, kind: &ApprovalKind) -> String {
    match kind {
        ApprovalKind::Notar(hash) => format!("approve {slot} notar {}", hash_token(hash)),
        ApprovalKind::NotarFallback(hash) => {
            format!("approve {slot} notar_fallback {}", hash_token(hash))
        }
        ApprovalKind::Skip => format!("approve {slot} skip"),
    }
}

/// Returns the tokens of a block: its slot and its hash.
fn block_tokens((slot, hash): &BlockId) -> String {
    format!("{slot} {}", hash_token(hash))
}

/// Returns the token of a hash: the byte that all its bytes are.
///
/// # Panics
///
/// Panics if the hash's bytes are not all the same.
fn hash_token(hash: &BlockHash) -> u8 {
    let bytes = hash.to_bytes();
    assert!(
        bytes.iter().all(|&b| b == bytes[0]),
        "transcripts only hold hashes of one repeated byte"
    );
    bytes[0]
}

/// Returns the hash whose token is `token`.
fn hash_of(token: &str) -> BlockHash {
    let byte = u8::try_from(number(token)).expect("a hash token is a byte");
    Hash::from_bytes_for_test([byte; 32]).into()
}

/// Reads a number token.
fn number(token: &str) -> u64 {
    token
        .parse()
        .unwrap_or_else(|_| panic!("not a number: {token:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every kind of event survives encoding and decoding.
    #[test]
    fn events_round_trip() {
        let lines = [
            "block 5 1 4 2",
            "first_shred 3",
            "invalid_block 3",
            "parent_ready 4 0 0",
            "safe_to_notar 6 2",
            "safe_to_skip 6",
            "cert 2 notar 1",
            "cert 2 notar_fallback 2",
            "cert 2 skip",
            "cert 2 fast_final 1",
            "cert 2 final",
            "approve 7 notar 1",
            "approve 7 notar_fallback 2",
            "approve 7 skip",
            "standstill 9",
            "timeout 1",
            "crashed_leader 1",
        ];
        for line in lines {
            assert_eq!(Event::decode(line).encode(), line);
        }
    }

    /// A short run: a block in a window's first slot is voted on once its parent is ready,
    /// and a refused vote leaves the slot unvoted.
    #[test]
    fn replays_a_run() {
        let input = "run\nblock 1 1 0 0 | n\nblock 1 1 0 0\ntimeout 2\n";
        // Slot 1 is not first in its window, and its parent is genesis, in slot 0, so Votor
        // votes at once. The signer refuses, so the second arrival is voted on again.
        let expected = "run\nnotar 1 1\nnotar 1 1\nskip 2\nskip 3\n";
        assert_eq!(replay(input), expected);
    }

    /// A notarization cert of slot 0, which holds only the genesis block, is ignored: Votor
    /// counts the genesis block as voted for, but never voted to notarize it (D27).
    #[test]
    fn ignores_a_notar_cert_of_genesis() {
        assert_eq!(replay("run\ncert 0 notar 0\n"), "run\n");
    }
}
