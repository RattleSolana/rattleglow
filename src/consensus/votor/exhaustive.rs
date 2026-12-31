// Copyright (c) Rattleglow contributors
// SPDX-License-Identifier: Apache-2.0

//! Exhaustive bounded checks of Votor's decisions.
//!
//! These tests run [`VotorCore`], the code the node runs, on *every* sequence of events up
//! to a length: over two leader windows (slots 0 to 7), two candidate blocks per slot, any
//! parent for each block, every pool, blockstore and timeout event, and with the signer
//! refusing any subset of the votes it is asked to sign. Each vote Votor casts is checked
//! against the rules that `Run` in `proofs/src/Safety.antt` takes as hypotheses, and what it
//! does after each event against the duties `Live` in `proofs/src/Liveness.antt` asks of it.
//! The randomized rule monitor in `votor.rs` checks the same rules on longer sequences, but
//! only on samples.
//!
//! Every choice a run makes (the next event, its slot, block and parent, and whether the
//! signer refuses) comes from [`Choices`], which replays a trail of choices and then moves
//! to the next one, so the runs together cover every combination exactly once.

use super::logic::{Effects, Intent, Timeout, VotorCore};
use super::transcript::{self, Event};
use crate::consensus::blockstore::{BlockInfo, BlockstoreEvent};
use crate::consensus::pool::PoolEvent;
use crate::consensus::{ApprovalKind, CertKind};
use crate::crypto::Hash;
use crate::crypto::merkle::{BlockHash, GENESIS_BLOCK_HASH};
use crate::{BlockId, Slot};

/// Slots the checks use: two leader windows, 0 to 3 and 4 to 7.
const SLOTS: u64 = 8;

/// Candidate blocks per slot.
const CANDIDATES: usize = 2;

/// The choices of one run, replayed from a trail that [`Choices::advance`] moves through
/// every combination.
#[derive(Default)]
struct Choices {
    /// For each choice made so far in this run: the option taken and the number of options.
    trail: Vec<(usize, usize)>,
    /// How many choices of the trail this run has made.
    position: usize,
}

impl Choices {
    /// Returns one of `options` choices, `0` to `options - 1`.
    fn choose(&mut self, options: usize) -> usize {
        assert!(options > 0);
        let choice = if let Some(&(choice, recorded)) = self.trail.get(self.position) {
            assert_eq!(recorded, options, "runs must be deterministic");
            choice
        } else {
            self.trail.push((0, options));
            0
        };
        self.position += 1;
        choice
    }

    /// Moves to the next combination of choices, returning `false` once all were run.
    fn advance(&mut self) -> bool {
        assert_eq!(self.position, self.trail.len(), "a run made fewer choices");
        while let Some((choice, options)) = self.trail.pop() {
            if choice + 1 < options {
                self.trail.push((choice + 1, options));
                self.position = 0;
                return true;
            }
        }
        false
    }

    fn slot(&mut self) -> Slot {
        Slot::new(self.choose(SLOTS as usize) as u64)
    }

    fn hash(&mut self) -> BlockHash {
        hash(self.choose(CANDIDATES))
    }

    /// Returns the genesis block or any candidate block.
    fn block(&mut self) -> BlockId {
        match self.choose(1 + SLOTS as usize * CANDIDATES) {
            0 => (Slot::genesis(), GENESIS_BLOCK_HASH),
            i => (
                Slot::new(((i - 1) / CANDIDATES) as u64),
                hash((i - 1) % CANDIDATES),
            ),
        }
    }
}

/// Returns candidate block `i` of its slot.
fn hash(i: usize) -> BlockHash {
    Hash::from_bytes_for_test([i as u8 + 1; 32]).into()
}

/// What the rules depend on: the events so far, the votes cast so far, and the parent of
/// every block that arrived, chosen when it first arrives and kept after.
#[derive(Clone, Default)]
struct Monitor {
    parents: Vec<(BlockId, BlockId)>,
    parents_ready: Vec<(Slot, BlockId)>,
    notar_certs: Vec<BlockId>,
    safe_to_notar: Vec<BlockId>,
    safe_to_skip: Vec<Slot>,
    notar_votes: Vec<BlockId>,
    /// Slots with a notarization or skip vote.
    first_round: Vec<Slot>,
    /// Slots with a fallback vote.
    fallback: Vec<Slot>,
    finalized: Vec<Slot>,
    notar_fallback_votes: Vec<BlockId>,
    skip_fallback_votes: Vec<Slot>,
}

impl Monitor {
    fn parent(&self, block: &BlockId) -> Option<BlockId> {
        self.parents
            .iter()
            .find(|(b, _)| b == block)
            .map(|(_, parent)| parent.clone())
    }
}

/// How often each kind of vote was cast over all runs, to show the checks are not vacuous.
#[derive(Clone, Debug, Default)]
struct Counts {
    runs: u64,
    notar: u64,
    skip: u64,
    final_: u64,
    notar_fallback: u64,
    skip_fallback: u64,
    refused: u64,
    duties: u64,
}

/// A run's transcript, as `transcript.rs` describes: its input and output so far, and the
/// signer's answers during the current event.
#[derive(Default)]
struct Recording {
    input: String,
    output: String,
    answers: Vec<&'static str>,
}

impl Recording {
    /// Adds the line of `event` and the signer's answers while Votor handled it.
    fn event(&mut self, event: &str) {
        self.input.push_str(event);
        if !self.answers.is_empty() {
            self.input.push_str(" | ");
            self.input.push_str(&self.answers.join(" "));
            self.answers.clear();
        }
        self.input.push('\n');
    }

    /// Adds an effect's line.
    fn effect(&mut self, line: &str) {
        self.output.push_str(line);
        self.output.push('\n');
    }
}

/// The effects of one run: the signer, which refuses when the choices say so if
/// `refusals`, the monitor, which checks every vote cast, and the run's transcript if it
/// is recorded.
struct Checked<'a> {
    monitor: Monitor,
    choices: &'a mut Choices,
    counts: &'a mut Counts,
    refusals: bool,
    recording: Option<Recording>,
}

impl Effects for Checked<'_> {
    fn cast(&mut self, intent: Intent) -> bool {
        let refused = self.refusals && self.choices.choose(2) == 1;
        if let Some(recording) = &mut self.recording {
            recording.effect(&transcript::intent_line(&intent));
            recording.answers.push(transcript::answer_token(!refused));
        }
        // Every vote Votor asks to sign must follow the rules, even one the signer then
        // refuses: Votor decides before it knows the answer, and the Rattle copy's contract
        // on `cast` asks the same. Only a signed vote counts in the rules after it.
        let saved = refused.then(|| (self.monitor.clone(), self.counts.clone()));
        let m = &mut self.monitor;
        match intent {
            // Lemma 22, and Algorithm 2, line 11 (`notar_signed`, `notar_in_window`,
            // `notar_after_parent_ready`).
            Intent::Notar(slot, hash) => {
                assert!(
                    !m.first_round.contains(&slot),
                    "one first-round vote a slot"
                );
                let parent = m
                    .parent(&(slot, hash.clone()))
                    .expect("notarization only of a block that arrived");
                if slot.is_start_of_window() {
                    assert!(
                        m.parents_ready.contains(&(slot, parent)),
                        "notarization in a window's first slot needs ParentReady"
                    );
                } else {
                    assert!(
                        parent.0.inner() + 1 == slot.inner()
                            && (parent == (Slot::genesis(), GENESIS_BLOCK_HASH)
                                || m.notar_votes.contains(&parent)),
                        "notarization in a later slot needs a vote for the parent"
                    );
                }
                m.first_round.push(slot);
                m.notar_votes.push((slot, hash));
                self.counts.notar += 1;
            }
            // Lemma 22 (`skip_signed`).
            Intent::Skip(slot) => {
                assert!(
                    !m.first_round.contains(&slot),
                    "one first-round vote a slot"
                );
                m.first_round.push(slot);
                self.counts.skip += 1;
            }
            // Algorithm 2, line 19, and Lemma 24 (`final_notarized`, `final_no_fallback`,
            // `final_no_skip_fallback`).
            Intent::Final(slot) => {
                assert!(
                    m.notar_votes
                        .iter()
                        .any(|b| b.0 == slot && m.notar_certs.contains(b)),
                    "finalization needs a vote for a notarized block"
                );
                assert!(
                    !m.fallback.contains(&slot),
                    "no finalization after a fallback vote"
                );
                m.finalized.push(slot);
                self.counts.final_ += 1;
            }
            // Definition 16, and Lemma 24 (`safe_to_notar`, `safe_to_skip`).
            Intent::NotarFallback(slot, hash) => {
                let block = (slot, hash);
                assert!(
                    m.safe_to_notar.contains(&block),
                    "notar-fallback needs SafeToNotar"
                );
                assert!(
                    !m.finalized.contains(&slot),
                    "no fallback vote after finalization"
                );
                m.notar_fallback_votes.push(block);
                m.fallback.push(slot);
                self.counts.notar_fallback += 1;
            }
            Intent::SkipFallback(slot) => {
                assert!(
                    m.safe_to_skip.contains(&slot),
                    "skip-fallback needs SafeToSkip"
                );
                assert!(
                    !m.finalized.contains(&slot),
                    "no fallback vote after finalization"
                );
                m.skip_fallback_votes.push(slot);
                m.fallback.push(slot);
                self.counts.skip_fallback += 1;
            }
            Intent::Approve(..) => {}
        }
        if let Some((monitor, counts)) = saved {
            self.monitor = monitor;
            *self.counts = counts;
            self.counts.refused += 1;
            return false;
        }
        true
    }

    fn set_timeouts(&mut self, window: Slot) {
        assert!(window.is_start_of_window(), "timeouts are set for windows");
        if let Some(recording) = &mut self.recording {
            recording.effect(&transcript::timeouts_line(window));
        }
    }
}

/// What `Live` says Votor must have done after one event.
enum Duty {
    /// `votes_on_timeout`: a notarization or skip vote in the slot.
    Vote(Slot),
    /// `skip_fallback_on`: a skip-fallback vote in the slot.
    SkipFallback(Slot),
    /// `notar_fallback_on`: a notar-fallback vote for the block.
    NotarFallback(BlockId),
}

/// Runs Votor on one sequence of `steps` events, as the choices say, checking every vote;
/// and if `duties`, also checking that Votor did what `Live` asks after each event. Returns
/// the run's transcript if `record`.
fn run(
    steps: usize,
    refusals: bool,
    duties: bool,
    record: bool,
    choices: &mut Choices,
    counts: &mut Counts,
) -> Option<Recording> {
    let mut fx = Checked {
        monitor: Monitor::default(),
        choices,
        counts,
        refusals,
        recording: record.then(|| Recording {
            input: "run\n".to_owned(),
            output: "run\n".to_owned(),
            ..Recording::default()
        }),
    };
    let mut votor = VotorCore::new();
    for _ in 0..steps {
        let kind = fx.choices.choose(11);
        let slot = fx.choices.slot();
        // `Live` has no pruning; duties for slots the votor pruned or retired are waived
        let live = !votor.is_retired(slot) && slot >= votor.first_unpruned_slot();
        let mut duty = None;
        let event = match kind {
            0 => {
                let hash = fx.choices.hash();
                let block = (slot, hash.clone());
                let parent = match fx.monitor.parent(&block) {
                    Some(parent) => parent,
                    None => {
                        let parent = fx.choices.block();
                        fx.monitor.parents.push((block, parent.clone()));
                        parent
                    }
                };
                Event::Blockstore(BlockstoreEvent::Block {
                    slot,
                    block_info: BlockInfo { parent, hash },
                })
            }
            1 => {
                let slot = slot.first_slot_in_window();
                let parent = fx.choices.block();
                fx.monitor.parents_ready.push((slot, parent.clone()));
                Event::Pool(PoolEvent::ParentReady { slot, parent })
            }
            2 => {
                let hash = fx.choices.hash();
                fx.monitor.notar_certs.push((slot, hash.clone()));
                Event::Pool(PoolEvent::WeakCert(slot, CertKind::Notar(hash)))
            }
            3 => {
                let block = (slot, fx.choices.hash());
                duty = live.then(|| Duty::NotarFallback(block.clone()));
                fx.monitor.safe_to_notar.push(block.clone());
                Event::Pool(PoolEvent::SafeToNotar(block))
            }
            4 => {
                duty = live.then_some(Duty::SkipFallback(slot));
                fx.monitor.safe_to_skip.push(slot);
                Event::Pool(PoolEvent::SafeToSkip(slot))
            }
            5 => {
                let kind = match fx.choices.choose(4) {
                    0 => CertKind::Final,
                    1 => CertKind::FastFinal(fx.choices.hash()),
                    2 => CertKind::Skip,
                    _ => CertKind::NotarFallback(fx.choices.hash()),
                };
                Event::Pool(PoolEvent::WeakCert(slot, kind))
            }
            6 => {
                let kind = match fx.choices.choose(3) {
                    0 => ApprovalKind::Notar(fx.choices.hash()),
                    1 => ApprovalKind::NotarFallback(fx.choices.hash()),
                    _ => ApprovalKind::Skip,
                };
                Event::Pool(PoolEvent::Approve(slot, kind))
            }
            7 => {
                if slot > votor.highest_final_cert_slot && !votor.is_retired(slot) {
                    duty = Some(Duty::Vote(slot));
                }
                Event::Timeout(Timeout::Timeout(slot))
            }
            8 => Event::Timeout(Timeout::CrashedLeader(slot)),
            9 => Event::Blockstore(BlockstoreEvent::FirstShred(slot)),
            _ => Event::Blockstore(BlockstoreEvent::InvalidBlock(slot)),
        };
        let line = fx.recording.is_some().then(|| event.encode());
        event.apply(&mut votor, &mut fx);
        if let (Some(recording), Some(line)) = (&mut fx.recording, line) {
            recording.event(&line);
        }
        if duties {
            let m = &fx.monitor;
            match &duty {
                Some(Duty::Vote(slot)) => {
                    assert!(m.first_round.contains(slot), "votes on timeout");
                }
                Some(Duty::SkipFallback(slot)) => {
                    assert!(
                        m.skip_fallback_votes.contains(slot),
                        "skip-fallback on SafeToSkip"
                    );
                }
                Some(Duty::NotarFallback(block)) => {
                    assert!(
                        m.notar_fallback_votes.contains(block),
                        "notar-fallback on SafeToNotar"
                    );
                }
                None => {}
            }
            fx.counts.duties += u64::from(duty.is_some());
        }
        // `its_over_notarized`: a slot is retired only once Votor voted to notarize a block
        // whose notarization cert it got
        for (slot, state) in &votor.slots {
            if state.retired && *slot != Slot::genesis() {
                let hash = state
                    .voted_notar
                    .clone()
                    .expect("retired after a notar vote");
                let block = (*slot, hash);
                assert!(fx.monitor.notar_votes.contains(&block));
                assert!(fx.monitor.notar_certs.contains(&block));
            }
        }
    }
    fx.counts.runs += 1;
    fx.recording
}

/// Runs Votor on every sequence of `steps` events and returns the counts.
fn run_all(steps: usize, refusals: bool, duties: bool) -> Counts {
    let mut choices = Choices::default();
    let mut counts = Counts::default();
    loop {
        run(steps, refusals, duties, false, &mut choices, &mut counts);
        if !choices.advance() {
            return counts;
        }
    }
}

/// Runs Votor on every sequence of `steps` events, with the signer refusing any subset of
/// the votes, checking every vote, and hands each run's transcript to `each`.
fn record_all(steps: usize, mut each: impl FnMut(Recording)) -> Counts {
    let mut choices = Choices::default();
    let mut counts = Counts::default();
    loop {
        let recording = run(steps, true, false, true, &mut choices, &mut counts)
            .expect("a recorded run has a transcript");
        each(recording);
        if !choices.advance() {
            return counts;
        }
    }
}

/// Every vote Votor casts follows the rules of `Run` on every sequence of two events, even
/// if the signer refuses any of the votes, and so does every vote that the signer refuses.
#[test]
fn safety_rules_on_all_sequences_of_2() {
    let counts = run_all(2, true, false);
    println!("{counts:?}");
    assert!(counts.notar > 0 && counts.skip > 0 && counts.final_ > 0);
    assert!(counts.notar_fallback > 0 && counts.skip_fallback > 0 && counts.refused > 0);
}

/// After each event of every sequence of two, Votor did what `Live` asks, when the signer
/// signs all it is asked to, as for a correct node.
#[test]
fn liveness_duties_on_all_sequences_of_2() {
    let counts = run_all(2, false, true);
    println!("{counts:?}");
    assert!(counts.duties > 0);
}

/// As [`safety_rules_on_all_sequences_of_2`], on every sequence of three events.
#[test]
#[ignore = "slow: 176 million runs for duties, 1.4 billion for safety"]
fn safety_rules_on_all_sequences_of_3() {
    let counts = run_all(3, true, false);
    println!("{counts:?}");
    assert!(counts.final_ > 0);
}

/// As [`liveness_duties_on_all_sequences_of_2`], on every sequence of three events.
#[test]
#[ignore = "slow: 176 million runs for duties, 1.4 billion for safety"]
fn liveness_duties_on_all_sequences_of_3() {
    let counts = run_all(3, false, true);
    println!("{counts:?}");
    assert!(counts.duties > 0);
}

/// The transcript of every sequence of two events, signer refusals included, holds all that
/// Votor decided on: replaying its input alone gives back its output.
#[test]
fn transcripts_replay_on_all_sequences_of_2() {
    let counts = record_all(2, |recording| {
        assert_eq!(
            transcript::replay(&recording.input),
            recording.output,
            "replaying the input of this run gives other effects:\n{}",
            recording.input
        );
    });
    println!("{counts:?}");
    assert!(counts.refused > 0);
}

/// Another implementation of Votor, the program that `RATTLE_VOTOR` names, does what
/// [`VotorCore`] does on every sequence of two events, signer refusals included.
///
/// The program reads a transcript's input on its standard input and writes its output, as
/// `transcript.rs` describes. All runs go to one process.
#[test]
#[ignore = "needs another implementation of Votor: set RATTLE_VOTOR to its program"]
fn rattle_votor_agrees_on_all_sequences_of_2() {
    use std::io::{Read as _, Write as _};
    use std::process::{Command, Stdio};

    let program = std::env::var("RATTLE_VOTOR").expect("RATTLE_VOTOR names the program");
    let mut inputs = Vec::new();
    let mut expected = Vec::new();
    let counts = record_all(2, |recording| {
        inputs.push(recording.input);
        expected.push(recording.output);
    });
    println!("{counts:?}");

    let mut child = Command::new(&program)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("starting {program}: {e}"));
    let mut stdin = child.stdin.take().expect("piped stdin");
    let all_input = inputs.concat();
    // Writes from another thread, so a program that writes as it reads can't block us.
    let writer = std::thread::spawn(move || stdin.write_all(all_input.as_bytes()));
    let mut output = String::new();
    child
        .stdout
        .take()
        .expect("piped stdout")
        .read_to_string(&mut output)
        .expect("reading the program's output");
    writer
        .join()
        .expect("the writer thread")
        .expect("writing the program's input");
    assert!(child.wait().expect("waiting for the program").success());

    // Splits the output into runs, each starting with its `run` line.
    let mut runs: Vec<String> = Vec::new();
    for line in output.lines() {
        if line == "run" {
            runs.push(String::new());
        }
        let run = runs.last_mut().expect("output starts with `run`");
        run.push_str(line);
        run.push('\n');
    }
    assert_eq!(
        runs.len(),
        expected.len(),
        "the program's output has a run for each input"
    );
    for ((input, expected), actual) in inputs.iter().zip(&expected).zip(&runs) {
        assert_eq!(
            actual, expected,
            "the implementations differ on this run:\n{input}"
        );
    }
}
