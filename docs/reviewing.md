# A guide for reviewers

This page is for someone asked to check Rattleglow's proofs against the Alpenglow white paper. It says what most needs an outside eye, where to find each piece, and what is out of scope.

## Why a review is needed

The proofs in [`proofs/`](../proofs/README.md) are machine-checked: AnTT accepts every one, with no axioms, so the step from hypotheses to theorem is not in doubt. What a machine cannot check is whether the hypotheses and the theorem statements say what the paper says. Each model states the protocol's rules as fields of a record, and a field that reads the paper wrongly, or too generously, could make a theorem easy and wrong about the protocol. That reading is what this review is for. Every model has an example execution that meets all its hypotheses, so they do not contradict each other. That they are not too strong, or too weak, is for a reader.

You need the white paper, v1.2 (July 29, 2026), Sections 2 and 5. You don't need to run anything, but `just proofs` checks every proof in seconds once AnTT is built (see [`docs/overview.md`](overview.md#reproducing)). AnTT's syntax is close to Lean's and Agda's. The records below are mostly lists of plain statements, one per field, each with a comment naming the paper's rule.

A full review of items 1 to 4 below takes perhaps two days. Items 1 and 2 alone are the most valuable part.

## What to check, in order

### 1. The safety model's hypotheses: `Run`

[`proofs/src/Safety.antt`, line 154](../proofs/src/Safety.antt). Theorem 3 (`safety`, line 820) holds of every execution meeting these. [`proofs/README.md`, "Votor across slots"](../proofs/README.md#votor-across-slots) lists each field with the paper's rule it stands for. For each, the questions are:

- Does the field say what the cited lemma, definition or algorithm line says, for correct nodes?
- Is it something the protocol guarantees, or does it assume more than the protocol gives?

Fields most worth a second reading:

- `notar_after_parent_ready` and `notar_in_window`: Algorithm 2, line 11, and Definition 15, with the genesis block as an exception (D20).
- `safe_to_notar` and `safe_to_skip`: Definition 16. `safe_to_skip` is read as "skips and notarizations of blocks other than any one block hold 40% of stake".
- `first`, `notar_signed` and `skip_signed`: Lemma 22, applied to leaders too, whose block commitment counts as a notarization vote (D24).
- `cert_votes`: Lemma 66, which ties a weak cert recorded from approvals to votes.

Also check the theorem statement itself: finalization is a fast-finalization cert, or a finalization cert with a notarization cert (Definition 14), and the conclusion is that one block is an ancestor of the other.

### 2. The six notes on the paper

[`docs/paper-notes.md`](paper-notes.md) lists six places where the proofs needed something the paper does not state. For each: is it a real gap in the paper's argument, or a misreading here? Notes 3 (Theorem 2's case analysis against Definition 16) and 4 (a leader's block commitment and Lemma 22) are the most substantive.

### 3. The liveness models: `Live`, `Timing` and `Window`

- `Live`: [`proofs/src/Liveness.antt`, line 103](../proofs/src/Liveness.antt), for Lemma 71 (`every_timeout`, line 772). Unlike `Run`, these fields also say what a correct node *does* once a condition holds, so a field that asks too much makes liveness easy. The fields are listed under ["Liveness without timing"](../proofs/README.md#liveness-without-timing).
- `Timing` and `Window`: [`proofs/src/Timing.antt`, lines 31 and 144](../proofs/src/Timing.antt), for Theorem 4 (`correct_leader_finalizes`, line 438). Points to check:
  - `rotor` takes Rotor's latency strictly below its bound, which is what lets ∆timeout be 4Δ (note 2, D23);
  - `skip_cause` is meant to be weaker than Definition 16, not stronger;
  - `set_ready` takes Lemma 71 as a hypothesis, which `Live` proves without time but this model does not.

### 4. The one-slot and one-cert models

- `Slot`: [`proofs/src/Fallback.antt`, line 139](../proofs/src/Fallback.antt), for Lemma 48 (`certs_le_four`, line 1165, and `fallback_votes_le_three`, line 1182). Its `view` field models what a node counted when it voted, and `safe_to_notar` assumes Definition 16's conditions only grow as the pool does.
- `Execution`: [`proofs/src/Certs.antt`, line 51](../proofs/src/Certs.antt), for Lemma 66 (`weak_cert_has_correct_voters`, line 96). Its approval rule (Definition 62) needs a node to record a block's notar-fallback cert no later than its notarization cert (D26).

### 5. Optional: the tests that link the models to the code

Nothing proves the Rust code meets these hypotheses. The tests that check it restate the rules in Rust:

- the rule monitor in `consensus::votor::tests` (`run_rule_monitor` in `src/consensus/votor.rs`);
- the checks in `src/consensus/votor/exhaustive.rs`;
- `pool::adversarial_tests`.

If you have time, check that these restate the same rules as `Run` and `Live`: a rule the tests check more loosely than the model assumes would leave a gap between the code and the proofs.

## Out of scope

- The security of SHA-256, ML-KEM and the other primitives; `Wots.antt` proves only the combinatorial step of WOTS-TS.
- The networking code, performance, and anything about Solana's production clients.
- Whether the paper's protocol is a good design. The question is only whether the models state it faithfully.

## How to report

For each item: agree, disagree or unsure, with the paper's page and a sentence of reasoning. A disagreement is most useful with a concrete execution that the model allows and the paper forbids, or the other way round. Every reading of the paper taken here is recorded in [`DECISIONS.md`](../DECISIONS.md), D1 to D26, if you want to see why one was taken.
