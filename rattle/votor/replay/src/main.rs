// Copyright (c) Rattleglow contributors
// SPDX-License-Identifier: Apache-2.0

//! Runs the Rattle votor on a transcript's input, read from standard input, and writes its
//! output, as `src/consensus/votor/transcript.rs` describes. The test
//! `rattle_votor_agrees_on_all_sequences_of_2` in `exhaustive.rs` runs it.

use std::collections::VecDeque;
use std::io::BufRead;

use votor::{
    ApprovalKind, BlockId, BlockInfo, BlockstoreEvent, CertKind, Effects, Intent, PoolEvent,
    Timeout, VotorCore,
};

/// A signer that answers as the transcript says, and records Votor's effects.
struct Scripted {
    answers: VecDeque<bool>,
    output: String,
}

fn approval_line(slot: u64, kind: ApprovalKind) -> String {
    match kind {
        ApprovalKind::Notar(hash) => format!("approve {} notar {}", slot, hash),
        ApprovalKind::NotarFallback(hash) => format!("approve {} notar_fallback {}", slot, hash),
        ApprovalKind::Skip => format!("approve {} skip", slot),
    }
}

impl Effects for Scripted {
    fn cast(&mut self, intent: Intent) -> bool {
        let line = match intent {
            Intent::Notar(slot, hash) => format!("notar {} {}", slot, hash),
            Intent::Skip(slot) => format!("skip {}", slot),
            Intent::Final(slot) => format!("final {}", slot),
            Intent::NotarFallback(slot, hash) => format!("notar_fallback {} {}", slot, hash),
            Intent::SkipFallback(slot) => format!("skip_fallback {}", slot),
            Intent::Approve(slot, kind) => approval_line(slot, kind),
        };
        self.output.push_str(&line);
        self.output.push('\n');
        match self.answers.pop_front() {
            Some(answer) => answer,
            None => true,
        }
    }

    fn set_timeouts(&mut self, window: u64) {
        self.output.push_str(&format!("timeouts {}\n", window));
    }
}

fn number(token: &str) -> u64 {
    match token.parse::<u64>() {
        Ok(n) => n,
        Err(_) => panic!("not a number: {}", token),
    }
}

enum Event {
    Pool(PoolEvent),
    Blockstore(BlockstoreEvent),
    Timeout(Timeout),
}

fn decode(line: &str) -> Event {
    let t: Vec<&str> = line.split_ascii_whitespace().collect();
    let n = |i: usize| number(t[i]);
    let block = |i: usize| BlockId { slot: number(t[i]), hash: number(t[i + 1]) };
    match (t[0], t.len()) {
        ("block", 5) => Event::Blockstore(BlockstoreEvent::Block {
            slot: n(1),
            block_info: BlockInfo { hash: n(2), parent: block(3) },
        }),
        ("first_shred", 2) => Event::Blockstore(BlockstoreEvent::FirstShred(n(1))),
        ("invalid_block", 2) => Event::Blockstore(BlockstoreEvent::InvalidBlock(n(1))),
        ("parent_ready", 4) => Event::Pool(PoolEvent::ParentReady { slot: n(1), parent: block(2) }),
        ("safe_to_notar", 3) => Event::Pool(PoolEvent::SafeToNotar(block(1))),
        ("safe_to_skip", 2) => Event::Pool(PoolEvent::SafeToSkip(n(1))),
        ("cert", 4) if t[2] == "notar" => Event::Pool(PoolEvent::WeakCert(n(1), CertKind::Notar(n(3)))),
        ("cert", 4) if t[2] == "notar_fallback" => {
            Event::Pool(PoolEvent::WeakCert(n(1), CertKind::NotarFallback(n(3))))
        }
        ("cert", 4) if t[2] == "fast_final" => {
            Event::Pool(PoolEvent::WeakCert(n(1), CertKind::FastFinal(n(3))))
        }
        ("cert", 3) if t[2] == "skip" => Event::Pool(PoolEvent::WeakCert(n(1), CertKind::Skip)),
        ("cert", 3) if t[2] == "final" => Event::Pool(PoolEvent::WeakCert(n(1), CertKind::Final)),
        ("approve", 4) if t[2] == "notar" => {
            Event::Pool(PoolEvent::Approve(n(1), ApprovalKind::Notar(n(3))))
        }
        ("approve", 4) if t[2] == "notar_fallback" => {
            Event::Pool(PoolEvent::Approve(n(1), ApprovalKind::NotarFallback(n(3))))
        }
        ("approve", 3) if t[2] == "skip" => Event::Pool(PoolEvent::Approve(n(1), ApprovalKind::Skip)),
        ("standstill", 2) => Event::Pool(PoolEvent::Standstill(n(1))),
        ("timeout", 2) => Event::Timeout(Timeout::Timeout(n(1))),
        ("crashed_leader", 2) => Event::Timeout(Timeout::CrashedLeader(n(1))),
        _ => panic!("not an event: {}", line),
    }
}

fn main() {
    let mut fx = Scripted { answers: VecDeque::new(), output: String::new() };
    let mut votor: Option<VotorCore> = None;
    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let line = line.expect("reading standard input");
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line == "run" {
            print!("{}", fx.output);
            fx.output.clear();
            votor = Some(VotorCore::new());
            fx.output.push_str("run\n");
            continue;
        }
        let (event, answers) = match line.split_once(" | ") {
            Some((event, answers)) => (event, answers),
            None => (line, ""),
        };
        fx.answers.clear();
        for answer in answers.split_ascii_whitespace() {
            fx.answers.push_back(match answer {
                "y" => true,
                "n" => false,
                _ => panic!("not an answer: {}", answer),
            });
        }
        let votor = votor.as_mut().expect("an event before the first `run`");
        match decode(event) {
            Event::Pool(event) => votor.handle_pool_event(event, &mut fx),
            Event::Blockstore(event) => votor.handle_blockstore_event(event, &mut fx),
            Event::Timeout(event) => votor.handle_timeout(event, &mut fx),
        }
    }
    print!("{}", fx.output);
}
