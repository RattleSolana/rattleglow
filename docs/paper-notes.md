# Notes on the white paper's proofs

These are places where machine-checking the safety and liveness arguments of the Alpenglow white paper, v1.2, and of its Quantumglow variant (Section 5) needed something the paper's proofs don't say, or read a definition differently from a proof that uses it. Each is phrased as a question for the authors.

None of them is confirmed. They are our readings, and the authors may have meant something that settles each one. In every case the theorem still holds in the models of [`proofs/`](../proofs/README.md), with the reading given. Page numbers are those of the v1.2 PDF.

## 1. Lemma 39: why has every correct node voted?

**The paper.** Lemma 39 (page 35): if correct nodes with more than 40% of stake vote to notarize a block `b`, all correct nodes observe a notar-fallback certificate for `b`. The proof (page 36) supposes that some correct node `v` casts neither a notarization nor a notar-fallback vote for `b`. It concludes that "by Definition 16 `v` will emit SafeToNotar(slot(b), hash(b))". But Definition 16 (page 22) issues SafeToNotar only "if the node voted in slot s already". The proof does not show that `v` voted in the slot.

**Question.** Is Lemma 39 meant to assume that every correct node voted in the slots involved? Or does an argument we missed show that they have?

**Here.** `Liveness.fallback_certified` takes as a hypothesis that all correct nodes voted in every slot of the window. Lemma 40 (`Liveness.slot_certified`) supplies it: once all correct nodes set the window's timeouts, each casts a vote in each slot (Lemma 36). Lemma 39 alone is therefore proved in less generality than the paper states it, but the chain to Lemma 71 is complete. See D22 in [`DECISIONS.md`](../DECISIONS.md).

## 2. Theorems 2 and 4: a tie between a block and its timeout

**The paper.** Definition 17's ∆timeout (page 23) is "(1∆ + 2∆) > (time needed for the leader to observe the certificates) + (latency of slice dissemination through Rotor)". Definition 65 sets Quantumglow's to 2∆ + 2∆ (page 59), in the same words. The proof of Theorem 2 then uses non-strict bounds on both sides (pages 38 and 39):
- correct nodes receive block `b_k` "by time t + 3∆ + (k − s + 1)·∆block";
- `v` emits Timeout(k) "at time t′ ≥ t + ∆timeout + (k − s + 1)·∆block ≥ t + 3∆ + (k − s + 1)·∆block".

Theorem 4 (page 62) carries this over with one more ∆ on each side. If both latencies reach their bounds, a block can arrive at the same instant its timeout fires. Whether the node then votes for the block or skips depends on which event it handles first.

**Question.** Is the "greater than" of Definitions 17 and 65 meant to say that the latencies are strictly below their bounds? Under that reading the timeout always fires after the block arrives.

**Here.** `Timing.correct_leader_finalizes` covers ∆timeout = 4∆, the paper's value and the code's (`DELTA_TIMEOUT`). It takes Rotor to deliver in strictly less than 2∆ (`Window.rotor`) and ParentReady to spread within 2∆ (Lemma 69, `Timing.ready_spreads`). Each correct node then votes before its own Timeout(i). See D23.

## 3. Theorem 2: which vote do SafeToNotar and SafeToSkip need?

**The paper.** The proof of Theorem 2 (page 38) rules out each cause of a correct node's first skip vote in the window. For SafeToNotar(j, …) it says the event "requires v to cast a skip vote in slot j first". For SafeToSkip(j) it says the event "requires that v cast some skip vote for slot j". Definition 16 (page 22) says otherwise:
- SafeToNotar(s, hash(b)) is issued if the node voted in slot s, "but not to notarize b", which allows a notarization of another block;
- SafeToSkip(s) is issued if the node voted in slot s, "but not to skip s": the node must have voted to notarize, not to skip.

**Question.** Is the case analysis meant to read Definition 16 differently, or should these two cases be argued as below?

**Here.** `Timing.slot_done` covers the cases Definition 16 allows, as follows.
- **SafeToNotar(j, x).** Notarizations of `x` from 20% of stake include a correct validator's, so `x` is the leader's block. `v`'s own vote in slot j is then either an earlier skip vote, ruled out by induction over `v`'s events, or a notarization of the leader's block, which is a vote for `x`.
- **SafeToSkip(j) after `v` voted to notarize.** Before slot i, all correct validators voted for the leader's block of slot j. So only byzantine stake, under 20%, is against it, short of the 40% needed. From slot i on, `v`'s notarization in slot j means it also voted for the leader's block of slot i (Algorithm 2, line 11), not to skip it.

The theorem holds as stated. See D23.

## 4. Lemma 22 and the leader's block commitment

**The paper.** Lemma 22 (page 30): a correct node casts only one notarization or skip vote per slot. The proof: such votes are cast only by `tryNotar` and `trySkipWindow` of Algorithm 2, both guarded by `Voted ∉ state[s]`. Quantumglow adds the block commitment (Section 5.3, page 54; Definition 53, page 56). After a block's last slice, the leader sends a commitment that "is exactly a notarization vote" and counts as one in tallies. The commitment is not sent through `tryNotar`. Section 5.5 (page 60) carries Lemma 22 over.

Consider a correct leader that voted for its block in slot s, then saw SafeToSkip(s) and ran `trySkipWindow(s)`. That skips the later slots of its window it has not voted in. If the leader then produces and commits blocks for those slots, it has signed a skip vote and a notarization vote in one slot.

**Question.** Should a leader stop producing blocks for slots it has skipped? Or should its commitment be checked against `Voted ∈ state[s]` before it is signed?

**Here.** `Run`, `Live` and `Slot` take Lemma 22 for every correct validator, leaders included. The Rust code meets it because its signer refuses a notarization vote of a slot after a skip vote of that slot, and the other way round (D17). `Keys.never_notar_and_skip` proves this of the signer model. See D24.

## 5. Lemma 71: where does the induction start?

**The paper.** Lemma 71 (page 61): all correct nodes set the timeouts for all slots, "by induction from Lemma 34 and Lemma 70" (Lemma 42 for Alpenglow). Lemma 70 gets ParentReady for the next window from the timeouts of the current one. Neither gives the first window's timeouts. ParentReady for the first window would need a certified parent before it, and the paper does not state such a block.

**Question.** Do all correct nodes set the first window's timeouts at the start, building on the genesis block?

**Here.** `Live.genesis_timeouts` assumes it: at the start, every correct node sets the timeouts of window 0, as the Rust votor does when it starts. From it, `Liveness.first_parent_ready` and `Liveness.every_timeout` prove Lemma 71 for every slot. See D25.

## 6. The genesis block

**The paper.** Definition 15 (ParentReady) needs a certificate for the parent. Algorithm 2, line 11 needs `VotedNotar(hash_parent)` in the slot before. The paper does not say how the first blocks satisfy either: no certificate or vote exists for a block before them.

**Question.** Is the genesis block meant to be a valid parent without a certificate or a vote?

**Here.** The genesis block is in slot 0. It counts as a parent without a certificate in ParentReady, and without a vote in Algorithm 2, line 11 (`Run`, `Live` and `Timing`). Without that exception, no correct node could vote in the first window. See D20.
