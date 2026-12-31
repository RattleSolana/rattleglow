// Copyright (c) Rattleglow contributors
// SPDX-License-Identifier: Apache-2.0

//! Randomized adversarial simulation of the pools of several nodes in one slot.
//!
//! Each correct node has its own [`PoolImpl`] and a small model of votor that reacts to
//! pool events by the rules of Algorithms 1 and 2 and Definition 62: vote notar or skip,
//! vote finalize on a notarization, vote notar-fallback or skip-fallback when safe, and
//! approve every weak cert. Byzantine validators, holding less than 20% of stake, send
//! arbitrary validly signed votes and approvals for up to three blocks to arbitrary
//! subsets of the correct nodes. The leader may equivocate between two blocks.
//! Messages are delivered in random order, but all are eventually delivered (after GST).
//!
//! At the end, checks that the properties the white paper (v1.2) proves hold for the
//! certs all correct nodes recorded:
//! - Safety: no two blocks notarized, nothing but the finalized block notarized(-fallback)
//!   or skipped in its slot (Lemmas 26, 30 and 31 with Theorem 3).
//! - Correct voter threshold: every weak cert is backed by votes of correct nodes that
//!   reach its threshold minus the byzantine stake (Lemma 66).
//! - Strong certs come with weak certs (Definition 63).
//! - Strong cert creation: a weak cert all correct nodes hold becomes a strong cert at
//!   all correct nodes (Lemma 68).
//! - Parent-ready agreement: all correct nodes end up with the same `ParentReady`
//!   events (Lemma 69, without its timing).
//! - Transferability: every node that finalized can prove it to third parties with a
//!   [`FinalityProof`] that verifies against the on-chain roots (Lemma 73, Section 5.7).
//! - The pool's rules that the liveness proof (`Live` in `proofs/src/Liveness.antt`) takes
//!   as hypotheses, once every message has arrived: each weak cert that correct votes reach
//!   is recorded (`records_weak`) and approved (`approves_recorded`); each strong cert that
//!   correct approvals reach is recorded (`records_strong`); `SafeToNotar` and `SafeToSkip`
//!   are sent whenever Definition 16 allows them (`notar_fallback_on`, `skip_fallback_on`);
//!   and a strong notar-fallback cert of the window's last slot makes its block a ready
//!   parent of the next window (Definition 64, as `timeouts_set` uses it).
//!
//! This is testing, not proof: it samples executions, it does not cover them all.

use std::collections::{BTreeSet, VecDeque};
use std::sync::{Arc, OnceLock};

use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use tokio::sync::mpsc;

use super::{Pool, PoolEvent, PoolImpl};
use crate::consensus::{
    Approval, ApprovalKind, CertKind, EpochInfo, Finalization, ValidatedApproval, ValidatedVote,
    ValidatorEpochInfo, Vote,
};
use crate::crypto::Hash;
use crate::crypto::ax::{AxEpochRoots, AxSigner};
use crate::crypto::merkle::BlockHash;
use crate::test_utils::{generate_validators_with_ax_keys, test_ax_signer};
use crate::{BlockId, Slot, Stake, ValidatorIndex};

/// Number of validators, each with the same stake.
const VALIDATORS: u64 = 11;
/// The slot under attack: the last of its window, so that its certs make parents ready.
const SLOT: Slot = Slot::new(7);
/// The parent of all blocks in [`SLOT`], fast-finalized before the attack.
const PARENT_SLOT: Slot = Slot::new(6);

/// The epoch, with Ax public keys, shared by all runs as generating keys is slow.
fn epoch() -> &'static EpochInfo {
    static EPOCH: OnceLock<EpochInfo> = OnceLock::new();
    EPOCH.get_or_init(|| generate_validators_with_ax_keys(VALIDATORS).1)
}

/// A message on its way to a correct node.
#[derive(Clone, Debug)]
enum Msg {
    Vote(Vote),
    Approval(Approval),
    /// The block arrives, by dissemination or repair.
    Block(BlockHash),
    /// The node votes in the slot: notar for the block it received, or skip on timeout.
    Initial(Option<BlockHash>),
}

/// How byzantine validators attack.
#[derive(Clone, Copy, Debug)]
enum Attack {
    /// Random messages to random correct nodes.
    Random,
    /// Two groups of correct nodes are each told a different block won.
    SplitBrain,
}

/// One run's setup.
#[derive(Clone, Debug)]
struct Scenario {
    attack: Attack,
    /// Initial vote of each correct node.
    initial: Vec<Option<BlockHash>>,
    /// The group of each correct node for [`Attack::SplitBrain`].
    group: Vec<bool>,
    /// Random byzantine messages per byzantine validator.
    noise: usize,
}

/// Votor's per-slot state, as far as it matters for the slot.
#[derive(Default)]
struct VotorModel {
    voted: bool,
    voted_notar: Option<BlockHash>,
    notarized: Option<BlockHash>,
    bad_window: bool,
    retired: bool,
}

struct Node {
    id: ValidatorIndex,
    pool: PoolImpl,
    events: mpsc::Receiver<PoolEvent>,
    _repair: mpsc::Receiver<BlockId>,
    signer: AxSigner,
    votor: VotorModel,
    known_blocks: BTreeSet<BlockHash>,
    parents_ready: BTreeSet<(Slot, BlockId)>,
    /// Events the pool sent although their conditions did not hold.
    bad_events: Vec<String>,
    /// Strong certs already checked by [`Node::check_new_strong_certs`].
    strong_checked: BTreeSet<CertKind>,
    /// Blocks the pool sent `SafeToNotar` for.
    safe_to_notar: BTreeSet<BlockHash>,
    /// Whether the pool sent `SafeToSkip`.
    safe_to_skip: bool,
}

/// Duties of the pool checked by [`Sim::check_liveness`], by kind: weak certs, approvals,
/// strong certs, `SafeToNotar`, `SafeToSkip`, ready parents.
type Duties = [usize; 6];

struct Sim {
    rng: StdRng,
    nodes: Vec<Node>,
    queue: Vec<(usize, Msg)>,
    parent: BlockHash,
    blocks: [BlockHash; 3],
    /// Votes cast by correct nodes in [`SLOT`].
    correct_votes: Vec<Vote>,
    /// Approvals sent by correct nodes in [`SLOT`].
    correct_approvals: Vec<Approval>,
    byzantine: u64,
}

impl Sim {
    async fn new(seed: u64, byzantine: u64) -> Self {
        let num_correct = (VALIDATORS - byzantine) as usize;
        let epoch = Arc::new(epoch().clone());
        let mut nodes = Vec::with_capacity(num_correct);
        for i in 0..num_correct {
            let id = ValidatorIndex::new(i as u64);
            let (tx, events) = mpsc::channel(1 << 16);
            let (repair_tx, repair_rx) = mpsc::channel(1 << 16);
            let info = Arc::new(ValidatorEpochInfo::new(id, Arc::clone(&epoch)));
            nodes.push(Node {
                id,
                pool: PoolImpl::new(info, tx, repair_tx),
                events,
                _repair: repair_rx,
                signer: test_ax_signer(id.inner()),
                votor: VotorModel::default(),
                known_blocks: BTreeSet::new(),
                parents_ready: BTreeSet::new(),
                bad_events: Vec::new(),
                strong_checked: BTreeSet::new(),
                safe_to_notar: BTreeSet::new(),
                safe_to_skip: false,
            });
        }
        let mut sim = Self {
            rng: StdRng::seed_from_u64(seed),
            nodes,
            queue: Vec::new(),
            parent: Hash::random_for_test().into(),
            blocks: std::array::from_fn(|_| Hash::random_for_test().into()),
            correct_votes: Vec::new(),
            correct_approvals: Vec::new(),
            byzantine,
        };
        sim.finalize_parent().await;
        sim
    }

    /// Fast-finalizes the parent at every node, with votes of all validators.
    async fn finalize_parent(&mut self) {
        let votes: Vec<Vote> = (0..VALIDATORS)
            .map(|v| {
                let id = ValidatorIndex::new(v);
                let signer = test_ax_signer(v);
                Vote::new_notar(PARENT_SLOT, self.parent.clone(), &signer, id).unwrap()
            })
            .collect();
        for node in &mut self.nodes {
            for vote in &votes {
                let vote = ValidatedVote::new_unchecked(vote.clone());
                node.pool.add_vote(vote).await.unwrap();
            }
            while node.events.try_recv().is_ok() {}
            assert_eq!(node.pool.finalized_slot(), PARENT_SLOT);
        }
    }

    fn num_correct(&self) -> usize {
        self.nodes.len()
    }

    /// Queues the correct nodes' initial votes, block arrivals and the byzantine messages.
    fn schedule(&mut self, scenario: &Scenario) {
        for (node, initial) in scenario.initial.iter().enumerate().take(self.num_correct()) {
            self.queue.push((node, Msg::Initial(initial.clone())));
            for block in self.blocks[..2].iter().cloned() {
                self.queue.push((node, Msg::Block(block)));
            }
        }
        for v in self.num_correct() as u64..VALIDATORS {
            match scenario.attack {
                Attack::Random => {}
                Attack::SplitBrain => self.split_brain(ValidatorIndex::new(v), &scenario.group),
            }
            for _ in 0..scenario.noise {
                self.random_message(ValidatorIndex::new(v));
            }
        }
    }

    /// Tells each group of correct nodes that a different block won, with every message
    /// that could count towards its certs.
    fn split_brain(&mut self, v: ValidatorIndex, group: &[bool]) {
        for (node, &second) in group.iter().enumerate() {
            let hash = &self.blocks[usize::from(second)];
            let messages = [
                byzantine_vote(v, |s| Vote::new_notar(SLOT, hash.clone(), s, v)),
                byzantine_vote(v, |s| Vote::new_final(SLOT, s, v)),
                byzantine_approval(v, ApprovalKind::Notar(hash.clone())),
                byzantine_approval(v, ApprovalKind::NotarFallback(hash.clone())),
            ];
            for msg in messages {
                self.queue.push((node, msg));
            }
        }
    }

    /// Queues a random validly signed message from `v` to random correct nodes.
    fn random_message(&mut self, v: ValidatorIndex) {
        let hash = self.blocks[self.rng.random_range(0..3)].clone();
        let msg = match self.rng.random_range(0..8) {
            0 => byzantine_vote(v, |s| Vote::new_notar(SLOT, hash.clone(), s, v)),
            1 => byzantine_vote(v, |s| Vote::new_notar_fallback(SLOT, hash.clone(), s, v)),
            2 => byzantine_vote(v, |s| Vote::new_skip(SLOT, s, v)),
            3 => byzantine_vote(v, |s| Vote::new_skip_fallback(SLOT, s, v)),
            4 => byzantine_vote(v, |s| Vote::new_final(SLOT, s, v)),
            5 => byzantine_approval(v, ApprovalKind::Notar(hash)),
            6 => byzantine_approval(v, ApprovalKind::NotarFallback(hash)),
            _ => byzantine_approval(v, ApprovalKind::Skip),
        };
        for node in 0..self.num_correct() {
            if self.rng.random_bool(0.5) {
                self.queue.push((node, msg.clone()));
            }
        }
    }

    /// Delivers all messages in random order, until none are left.
    async fn run(&mut self) {
        while !self.queue.is_empty() {
            let index = self.rng.random_range(0..self.queue.len());
            let (node, msg) = self.queue.swap_remove(index);
            self.deliver(node, msg).await;
        }
    }

    /// Delivers a message to a node, and lets the node react to it.
    ///
    /// What the node sends reaches its own pool right away, and the others' later.
    async fn deliver(&mut self, node: usize, msg: Msg) {
        let mut local = VecDeque::from([msg]);
        while let Some(msg) = local.pop_front() {
            let n = &mut self.nodes[node];
            let mut outgoing = Vec::new();
            match msg {
                Msg::Vote(vote) => {
                    // byzantine and repeated votes may be rejected, which is fine
                    let _ = n.pool.add_vote(ValidatedVote::new_unchecked(vote)).await;
                }
                Msg::Approval(approval) => {
                    let approval = ValidatedApproval::new_unchecked(approval);
                    let _ = n.pool.add_approval(approval).await;
                    n.check_new_strong_certs();
                }
                Msg::Block(hash) => n.receive_block(&hash, &self.parent).await,
                Msg::Initial(choice) => {
                    if let Some(hash) = &choice {
                        n.receive_block(hash, &self.parent).await;
                    }
                    outgoing.extend(n.initial_vote(choice));
                }
            }
            while let Ok(event) = n.events.try_recv() {
                outgoing.extend(n.handle_event(event));
            }
            for out in outgoing {
                match &out {
                    Msg::Vote(vote) => self.correct_votes.push(vote.clone()),
                    Msg::Approval(approval) => self.correct_approvals.push(approval.clone()),
                    Msg::Block(_) | Msg::Initial(_) => {}
                }
                for other in 0..self.nodes.len() {
                    if other != node {
                        self.queue.push((other, out.clone()));
                    }
                }
                local.push_back(out);
            }
        }
    }

    /// Returns the stake of correct nodes that cast a vote in [`SLOT`] matching `counts`.
    fn correct_stake(&self, counts: impl Fn(&Vote) -> bool) -> Stake {
        let voters: BTreeSet<ValidatorIndex> = self
            .correct_votes
            .iter()
            .filter(|vote| counts(vote))
            .map(Vote::signer)
            .collect();
        voters.iter().map(|v| epoch().validator(*v).stake).sum()
    }

    /// Returns the stake of correct nodes that sent an approval in [`SLOT`] matching `counts`.
    fn correct_approval_stake(&self, counts: impl Fn(&ApprovalKind) -> bool) -> Stake {
        let approvers: BTreeSet<ValidatorIndex> = self
            .correct_approvals
            .iter()
            .filter(|approval| counts(approval.kind()))
            .map(Approval::signer)
            .collect();
        approvers.iter().map(|v| epoch().validator(*v).stake).sum()
    }

    /// Checks all properties; returns the first that does not hold, or else how many of
    /// the pool's liveness duties were checked.
    fn check(&self) -> Result<Duties, String> {
        self.check_events()?;
        self.check_safety()?;
        self.check_correct_voter_threshold()?;
        self.check_strong_certs()?;
        self.check_parent_ready_agreement()?;
        self.check_finality_proofs()?;
        self.check_liveness()
    }

    /// The pool's rules in `Live` (`proofs/src/Liveness.antt`), once every message arrived.
    fn check_liveness(&self) -> Result<Duties, String> {
        let mut duties = Duties::default();
        let mut weak_kinds = vec![CertKind::Skip, CertKind::Final];
        for hash in &self.blocks {
            weak_kinds.push(CertKind::Notar(hash.clone()));
            weak_kinds.push(CertKind::NotarFallback(hash.clone()));
            weak_kinds.push(CertKind::FastFinal(hash.clone()));
        }
        for (i, n) in self.nodes.iter().enumerate() {
            let c = &n.pool.slot_states[&SLOT].certificates;
            let holds = |kind: &CertKind| match kind {
                CertKind::Notar(h) => c.notar.as_ref() == Some(h),
                CertKind::NotarFallback(h) => c.notar_fallback.contains(h),
                CertKind::Skip => c.skip,
                CertKind::FastFinal(h) => c.fast_finalize.as_ref() == Some(h),
                CertKind::Final => c.finalize,
            };
            let approved = |kind: &ApprovalKind| {
                self.correct_approvals.iter().any(|a| {
                    a.signer() == n.id
                        && (a.kind() == kind
                            || matches!(kind, ApprovalKind::NotarFallback(h)
                                if a.kind() == &ApprovalKind::Notar(h.clone())))
                })
            };
            for kind in &weak_kinds {
                // `records_weak`: correct votes alone reach the threshold
                let correct = self.correct_stake(|vote| supports(kind, vote));
                let reached = match kind {
                    CertKind::FastFinal(_) => epoch().is_strong_quorum(correct),
                    _ => epoch().is_quorum(correct),
                };
                if reached {
                    if !holds(kind) {
                        return Err(format!(
                            "node {i} lacks {kind:?} with {correct:?} of correct votes"
                        ));
                    }
                    duties[0] += 1;
                }
                // `approves_recorded`
                if holds(kind)
                    && let Some(approval) = kind.approval()
                {
                    if !approved(&approval) {
                        return Err(format!("node {i} did not approve its {kind:?} cert"));
                    }
                    duties[1] += 1;
                }
            }
            // `records_strong`
            for hash in &self.blocks {
                let correct = self.correct_approval_stake(|kind| kind.block_hash() == Some(hash));
                if epoch().is_quorum(correct) {
                    if !c.strong_notar_fallback.contains(hash) {
                        return Err(format!(
                            "node {i} lacks a strong notar-fallback cert with {correct:?} of correct approvals"
                        ));
                    }
                    duties[2] += 1;
                }
            }
            let correct = self.correct_approval_stake(|kind| kind == &ApprovalKind::Skip);
            if epoch().is_quorum(correct) {
                if !c.strong_skip {
                    return Err(format!(
                        "node {i} lacks a strong skip cert with {correct:?} of correct approvals"
                    ));
                }
                duties[2] += 1;
            }
            // `notar_fallback_on` and `skip_fallback_on`: Definition 16 holds, so the event
            // was sent
            for hash in &self.blocks {
                if n.check_safe_to_notar(hash).is_ok() {
                    if !n.safe_to_notar.contains(hash) {
                        return Err(format!("node {i} got no SafeToNotar although it holds"));
                    }
                    duties[3] += 1;
                }
            }
            if n.check_safe_to_skip().is_ok() {
                if !n.safe_to_skip {
                    return Err(format!("node {i} got no SafeToSkip although it holds"));
                }
                duties[4] += 1;
            }
            // Definition 64: the next window's ready parents
            for hash in &c.strong_notar_fallback {
                let parent = (SLOT, hash.clone());
                if !n.parents_ready.contains(&(SLOT.next(), parent)) {
                    return Err(format!("node {i} has no ready parent after a strong cert"));
                }
                duties[5] += 1;
            }
        }
        Ok(duties)
    }

    /// Definition 16: pool events were only sent when their conditions held.
    fn check_events(&self) -> Result<(), String> {
        for (i, n) in self.nodes.iter().enumerate() {
            if let Some(bad) = n.bad_events.first() {
                return Err(format!("node {i}: {bad}"));
            }
        }
        Ok(())
    }

    /// Lemmas 26, 30 and 31, and Theorem 3 for one slot.
    fn check_safety(&self) -> Result<(), String> {
        let certs = || {
            self.nodes
                .iter()
                .map(|n| &n.pool.slot_states[&SLOT].certificates)
        };
        let notarized: BTreeSet<_> = certs().filter_map(|c| c.notar.clone()).collect();
        if notarized.len() > 1 {
            return Err(format!("two blocks notarized: {notarized:?}"));
        }
        let finalized: BTreeSet<_> = certs()
            .filter_map(|c| match (&c.fast_finalize, &c.notar) {
                (Some(hash), _) => Some(hash.clone()),
                (None, Some(hash)) if c.finalize => Some(hash.clone()),
                _ => None,
            })
            .collect();
        if finalized.len() > 1 {
            return Err(format!("two blocks finalized: {finalized:?}"));
        }
        if let Some(hash) = finalized.first() {
            for (i, c) in certs().enumerate() {
                if c.skip {
                    return Err(format!("node {i} skipped the finalized slot"));
                }
                if c.notar_fallback.iter().any(|h| h != hash) {
                    return Err(format!("node {i} notarized-fallback another block"));
                }
            }
        }
        Ok(())
    }

    /// Lemma 66: weak certs are backed by enough correct voters.
    fn check_correct_voter_threshold(&self) -> Result<(), String> {
        let byzantine = Stake::new(self.byzantine);
        for (i, n) in self.nodes.iter().enumerate() {
            let c = &n.pool.slot_states[&SLOT].certificates;
            let mut weak = Vec::new();
            weak.extend(c.notar.clone().map(CertKind::Notar));
            weak.extend(
                c.notar_fallback
                    .iter()
                    .cloned()
                    .map(CertKind::NotarFallback),
            );
            weak.extend(c.skip.then_some(CertKind::Skip));
            weak.extend(c.fast_finalize.clone().map(CertKind::FastFinal));
            weak.extend(c.finalize.then_some(CertKind::Final));
            for kind in weak {
                let correct = self.correct_stake(|vote| supports(&kind, vote));
                let met = match kind {
                    CertKind::FastFinal(_) => epoch().is_strong_quorum(correct + byzantine),
                    _ => epoch().is_quorum(correct + byzantine),
                };
                if !met {
                    return Err(format!(
                        "node {i} holds {kind:?} with only {correct:?} of correct votes"
                    ));
                }
            }
        }
        Ok(())
    }

    /// Definition 63, and Lemma 68 at the end of the run.
    fn check_strong_certs(&self) -> Result<(), String> {
        let certs: Vec<_> = self
            .nodes
            .iter()
            .map(|n| &n.pool.slot_states[&SLOT].certificates)
            .collect();
        for (i, c) in certs.iter().enumerate() {
            for hash in &c.strong_notar_fallback {
                if c.notar.as_ref() != Some(hash) && !c.notar_fallback.contains(hash) {
                    return Err(format!("node {i} has a strong cert without the weak one"));
                }
            }
            if c.strong_skip && !c.skip {
                return Err(format!(
                    "node {i} has a strong skip cert without the weak one"
                ));
            }
            // Definition 63: approvals from 60% of stake, of which byzantine nodes hold some
            let byzantine = Stake::new(self.byzantine);
            for hash in &c.strong_notar_fallback {
                let correct = self.correct_approval_stake(|kind| kind.block_hash() == Some(hash));
                if !epoch().is_quorum(correct + byzantine) {
                    return Err(format!(
                        "node {i} has a strong notar-fallback cert with only {correct:?} of correct approvals"
                    ));
                }
            }
            let correct = self.correct_approval_stake(|kind| kind == &ApprovalKind::Skip);
            if c.strong_skip && !epoch().is_quorum(correct + byzantine) {
                return Err(format!(
                    "node {i} has a strong skip cert with only {correct:?} of correct approvals"
                ));
            }
        }
        for hash in &self.blocks {
            let weak = |c: &&_| {
                let c: &super::slot_state::SlotCertificates = c;
                c.notar.as_ref() == Some(hash) || c.notar_fallback.contains(hash)
            };
            if certs.iter().all(weak)
                && !certs.iter().all(|c| c.strong_notar_fallback.contains(hash))
            {
                return Err("weak notar(-fallback) cert at all nodes, strong cert not".into());
            }
        }
        if certs.iter().all(|c| c.skip) && !certs.iter().all(|c| c.strong_skip) {
            return Err("weak skip cert at all nodes, strong cert not".into());
        }
        Ok(())
    }

    /// Lemma 69, without its timing: all nodes end with the same ready parents.
    fn check_parent_ready_agreement(&self) -> Result<(), String> {
        let first = &self.nodes[0].parents_ready;
        for (i, n) in self.nodes.iter().enumerate().skip(1) {
            if &n.parents_ready != first {
                return Err(format!(
                    "node {i} has parents ready {:?}, node 0 has {first:?}",
                    n.parents_ready
                ));
            }
        }
        Ok(())
    }

    /// Lemma 73 and Section 5.7: every finalizing node can prove it to third parties.
    fn check_finality_proofs(&self) -> Result<(), String> {
        let roots: AxEpochRoots = self.nodes[0]
            .pool
            .epoch_info
            .ax_keys()
            .expect("the epoch has Ax keys")
            .roots()
            .clone();
        for (i, n) in self.nodes.iter().enumerate() {
            let c = &n.pool.slot_states[&SLOT].certificates;
            let finalized = c
                .fast_finalize
                .clone()
                .or_else(|| c.notar.clone().filter(|_| c.finalize));
            let Some(hash) = finalized else {
                continue;
            };
            let Some(proof) = n.pool.finality_proof(SLOT) else {
                return Err(format!("node {i} finalized but cannot prove it"));
            };
            if proof.block_hash != hash {
                return Err(format!("node {i} proves another block final"));
            }
            let expected = if c.fast_finalize.is_some() {
                Finalization::Fast
            } else {
                Finalization::Slow
            };
            match proof.verify(epoch(), &roots) {
                Ok(kind) if kind == expected => {}
                other => return Err(format!("node {i}'s finality proof: {other:?}")),
            }
        }
        Ok(())
    }
}

impl Node {
    async fn receive_block(&mut self, hash: &BlockHash, parent: &BlockHash) {
        if self.known_blocks.insert(hash.clone()) {
            let block = (SLOT, hash.clone());
            self.pool
                .add_block(block, (PARENT_SLOT, parent.clone()))
                .await;
        }
    }

    /// Votes notar for the received block, or skip on timeout (Algorithm 2).
    fn initial_vote(&mut self, choice: Option<BlockHash>) -> Vec<Msg> {
        if self.votor.voted {
            return Vec::new();
        }
        self.votor.voted = true;
        let id = self.id;
        match choice {
            Some(hash) => {
                self.votor.voted_notar = Some(hash.clone());
                let vote = Vote::new_notar(SLOT, hash, &self.signer, id);
                let mut out = vec![Msg::Vote(vote.expect("correct nodes sign once"))];
                out.extend(self.try_final());
                out
            }
            None => {
                self.votor.bad_window = true;
                let vote = Vote::new_skip(SLOT, &self.signer, id);
                vec![Msg::Vote(vote.expect("correct nodes sign once"))]
            }
        }
    }

    /// Votes finalize once its notar vote's block is notarized, unless the window is bad.
    fn try_final(&mut self) -> Option<Msg> {
        let v = &self.votor;
        if v.retired || v.bad_window || v.notarized.is_none() || v.notarized != v.voted_notar {
            return None;
        }
        self.votor.retired = true;
        let vote = Vote::new_final(SLOT, &self.signer, self.id);
        Some(Msg::Vote(vote.expect("correct nodes sign once")))
    }

    /// Returns the stake of the validators whose votes this node's pool holds, by `kind`.
    ///
    /// Recounts the votes, rather than trusting the pool's running totals.
    fn received_stake(&self, counts: impl Fn(ValidatorIndex) -> bool) -> Stake {
        let validators = epoch().validators().iter();
        validators.filter(|v| counts(v.id)).map(|v| v.stake).sum()
    }

    /// Checks that each newly recorded strong cert is backed by approvals from 60% of
    /// stake that the pool holds right now (Definition 63).
    fn check_new_strong_certs(&mut self) {
        let state = &self.pool.slot_states[&SLOT];
        let c = &state.certificates;
        let mut strong: Vec<CertKind> = c
            .strong_notar_fallback
            .iter()
            .cloned()
            .map(CertKind::NotarFallback)
            .collect();
        strong.extend(c.strong_skip.then_some(CertKind::Skip));
        for kind in strong {
            if !self.strong_checked.insert(kind.clone()) {
                continue;
            }
            let counts = |approval: &Approval| match &kind {
                CertKind::NotarFallback(hash) => approval.kind().block_hash() == Some(hash),
                _ => approval.kind() == &ApprovalKind::Skip,
            };
            let stake = self.received_stake(|v| state.approvals.approvals_of(v).iter().any(counts));
            if !epoch().is_quorum(stake) {
                self.bad_events
                    .push(format!("strong {kind:?} cert with approvals of {stake:?}"));
            }
        }
    }

    /// Checks the conditions of `SafeToNotar` (Definition 16) at the time of the event.
    fn check_safe_to_notar(&self, hash: &BlockHash) -> Result<(), String> {
        let votes = &self.pool.slot_states[&SLOT].votes;
        let notar =
            self.received_stake(|v| votes.notar_of(v).is_some_and(|n| n.block_hash() == hash));
        let skip = self.received_stake(|v| votes.skip_of(v).is_some());
        let own_ok = self.votor.voted && self.votor.voted_notar.as_ref() != Some(hash);
        let e = epoch();
        let stake_ok =
            e.is_weak_quorum(notar) || (e.is_weakest_quorum(notar) && e.is_quorum(notar + skip));
        if own_ok && stake_ok {
            Ok(())
        } else {
            Err(format!(
                "SafeToNotar with notar {notar:?}, skip {skip:?}, own vote ok: {own_ok}"
            ))
        }
    }

    /// Checks the conditions of `SafeToSkip` (Definition 16) at the time of the event.
    fn check_safe_to_skip(&self) -> Result<(), String> {
        let votes = &self.pool.slot_states[&SLOT].votes;
        let skip = self.received_stake(|v| votes.skip_of(v).is_some());
        let mut notar = std::collections::BTreeMap::<BlockHash, Stake>::new();
        for validator in epoch().validators() {
            if let Some(vote) = votes.notar_of(validator.id) {
                *notar.entry(vote.block_hash().clone()).or_default() += validator.stake;
            }
        }
        let total: Stake = notar.values().copied().sum();
        let top = notar.values().copied().max().unwrap_or_default();
        let own_ok = self.votor.voted && self.votor.voted_notar.is_some();
        if own_ok && epoch().is_weak_quorum(skip + total - top) {
            Ok(())
        } else {
            Err(format!(
                "SafeToSkip with skip {skip:?}, notar {notar:?}, own vote ok: {own_ok}"
            ))
        }
    }

    /// Reacts to a pool event like votor does.
    fn handle_event(&mut self, event: PoolEvent) -> Vec<Msg> {
        let id = self.id;
        match &event {
            PoolEvent::SafeToNotar((_, hash)) => {
                self.safe_to_notar.insert(hash.clone());
            }
            PoolEvent::SafeToSkip(_) => self.safe_to_skip = true,
            _ => {}
        }
        match event {
            PoolEvent::ParentReady { slot, parent } => {
                self.parents_ready.insert((slot, parent));
                Vec::new()
            }
            PoolEvent::SafeToNotar((_, hash)) if !self.votor.retired => {
                if let Err(bad) = self.check_safe_to_notar(&hash) {
                    self.bad_events.push(bad);
                }
                self.votor.bad_window = true;
                let vote = Vote::new_notar_fallback(SLOT, hash, &self.signer, id);
                vec![Msg::Vote(vote.expect("correct nodes sign once"))]
            }
            PoolEvent::SafeToSkip(_) if !self.votor.retired => {
                if let Err(bad) = self.check_safe_to_skip() {
                    self.bad_events.push(bad);
                }
                self.votor.bad_window = true;
                let vote = Vote::new_skip_fallback(SLOT, &self.signer, id);
                vec![Msg::Vote(vote.expect("correct nodes sign once"))]
            }
            PoolEvent::WeakCert(slot, CertKind::Notar(hash)) if slot == SLOT => {
                self.votor.notarized = Some(hash);
                self.try_final().into_iter().collect()
            }
            PoolEvent::Approve(slot, kind) => {
                let approval = Approval::new(slot, kind, &self.signer, id);
                vec![Msg::Approval(approval.expect("correct nodes sign once"))]
            }
            _ => Vec::new(),
        }
    }
}

/// Returns `true` iff the vote counts towards a cert of the given kind.
fn supports(kind: &CertKind, vote: &Vote) -> bool {
    match (kind, vote) {
        (CertKind::Notar(h) | CertKind::FastFinal(h), Vote::Notar(v)) => v.block_hash() == h,
        (CertKind::NotarFallback(h), Vote::Notar(v)) => v.block_hash() == h,
        (CertKind::NotarFallback(h), Vote::NotarFallback(v)) => v.block_hash() == h,
        (CertKind::Skip, Vote::Skip(_) | Vote::SkipFallback(_)) => true,
        (CertKind::Final, Vote::Final(_)) => true,
        _ => false,
    }
}

/// Signs a vote as byzantine validator `v`, which may reuse its one-time keys.
fn byzantine_vote(v: ValidatorIndex, sign: impl FnOnce(&AxSigner) -> Option<Vote>) -> Msg {
    let signer = test_ax_signer(v.inner());
    Msg::Vote(sign(&signer).expect("a fresh signer signs"))
}

/// Signs an approval as byzantine validator `v`, which may reuse its one-time keys.
fn byzantine_approval(v: ValidatorIndex, kind: ApprovalKind) -> Msg {
    let signer = test_ax_signer(v.inner());
    Msg::Approval(Approval::new(SLOT, kind, &signer, v).expect("a fresh signer signs"))
}

/// Draws a random scenario with `byzantine` byzantine validators.
fn random_scenario(rng: &mut StdRng, byzantine: u64, blocks: &[BlockHash; 3]) -> Scenario {
    let num_correct = (VALIDATORS - byzantine) as usize;
    let attack = if rng.random_bool(0.5) {
        Attack::SplitBrain
    } else {
        Attack::Random
    };
    // the leader is honest, equivocates, or barely gets its block out
    let (p_first, p_second) = match rng.random_range(0..3) {
        0 => (0.9, 0.0),
        1 => (0.45, 0.45),
        _ => (0.3, 0.3),
    };
    let group: Vec<bool> = (0..num_correct).map(|_| rng.random_bool(0.5)).collect();
    let initial = (0..num_correct)
        .map(|node| {
            let x: f64 = rng.random();
            if x < p_first + p_second {
                let second = matches!(attack, Attack::SplitBrain) && group[node] || x >= p_first;
                Some(blocks[usize::from(second && p_second > 0.0)].clone())
            } else {
                None
            }
        })
        .collect();
    Scenario {
        attack,
        initial,
        group,
        noise: rng.random_range(0..12),
    }
}

/// Runs one random scenario; returns the scenario and the first violated property, or else
/// the liveness duties checked.
async fn run_one(seed: u64, byzantine: u64) -> Result<Duties, (Scenario, String)> {
    let mut sim = Sim::new(seed, byzantine).await;
    let blocks = sim.blocks.clone();
    let scenario = random_scenario(&mut sim.rng, byzantine, &blocks);
    sim.schedule(&scenario);
    sim.run().await;
    sim.check().map_err(|err| (scenario, err))
}

/// Runs `runs` random scenarios; returns the liveness duties checked, summed.
async fn run_many(byzantine: u64, runs: u64) -> Duties {
    let mut total = Duties::default();
    for seed in 0..runs {
        let seed = seed + 1_000_000 * byzantine;
        match run_one(seed, byzantine).await {
            Ok(duties) => {
                for (t, d) in total.iter_mut().zip(duties) {
                    *t += d;
                }
            }
            Err((scenario, err)) => {
                panic!("seed {seed}, {byzantine} byzantine, {scenario:?}: {err}")
            }
        }
    }
    println!(
        "{byzantine} byzantine, duties checked (weak, approved, strong, SafeToNotar, SafeToSkip, parent): {total:?}"
    );
    total
}

#[tokio::test]
async fn no_byzantine() {
    run_many(0, 20).await;
}

#[tokio::test]
async fn one_byzantine() {
    run_many(1, 30).await;
}

#[tokio::test]
async fn two_byzantine() {
    let duties = run_many(2, 40).await;
    // every kind of liveness duty came up
    assert!(duties.iter().all(|&n| n > 0), "duties: {duties:?}");
}

/// Many more runs, for the slow suite (a few minutes in release mode).
#[tokio::test]
#[ignore = "slow: run with --release --ignored"]
async fn many_runs() {
    for byzantine in 0..3 {
        run_many(byzantine, 1000).await;
    }
}

/// With an honest leader and no byzantine validators, all nodes fast-finalize the block.
#[tokio::test]
async fn honest_run_fast_finalizes() {
    const BYZ: u64 = 0;
    let scenario = |blocks: &[BlockHash; 3]| Scenario {
        attack: Attack::Random,
        initial: vec![Some(blocks[0].clone()); VALIDATORS as usize],
        group: vec![false; VALIDATORS as usize],
        noise: 0,
    };
    let mut sim = Sim::new(1, BYZ).await;
    let blocks = sim.blocks.clone();
    sim.schedule(&scenario(&blocks));
    sim.run().await;
    sim.check().unwrap();
    for node in &sim.nodes {
        let certs = &node.pool.slot_states[&SLOT].certificates;
        assert_eq!(certs.fast_finalize.as_ref(), Some(&blocks[0]));
        assert!(certs.strong_notar_fallback.contains(&blocks[0]));
        assert_eq!(node.pool.finalized_slot(), SLOT);
    }
}

/// With three byzantine validators (27% of stake), beyond what the protocol tolerates,
/// a split-brain attack notarizes two blocks, and the checks catch it.
///
/// This shows the checks can fail, so their passing above means something.
#[tokio::test]
async fn too_many_byzantine_break_safety() {
    const BYZ: u64 = 3;
    let scenario = |blocks: &[BlockHash; 3]| {
        let group: Vec<bool> = (0..8).map(|i| i >= 4).collect();
        Scenario {
            attack: Attack::SplitBrain,
            initial: group
                .iter()
                .map(|&g| Some(blocks[usize::from(g)].clone()))
                .collect(),
            group,
            noise: 0,
        }
    };
    let mut sim = Sim::new(1, BYZ).await;
    let blocks = sim.blocks.clone();
    sim.schedule(&scenario(&blocks));
    sim.run().await;
    let err = sim.check_safety().unwrap_err();
    assert!(err.contains("two blocks"), "{err}");
}
