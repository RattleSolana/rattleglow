# Rattleglow: an overview

This page is for readers who know BFT consensus but not this repository. It says what Rattleglow is, what has been machine-checked, what has only been tested, and what is not claimed. Every statement here comes from [`CLAIMS.md`](../CLAIMS.md), which is the authority if the two ever differ.

Rattleglow is an independent research prototype. It is not audited, not for production use, and not an Anza or Solana project.

## Quantumglow

Alpenglow is a proof-of-stake consensus protocol. Its voting part, Votor, finalizes a block in one round with 80% of stake, or in two rounds with 60%. Its dissemination part, Rotor, spreads a block through stake-weighted relays using erasure coding. Section 5 of the Alpenglow white paper, v1.2, defines **Quantumglow**, a post-quantum variant. Anza summarizes it in [*Quantumglow: Will Solana's Performance Survive Quantum Computing?*](https://www.anza.xyz/blog/quantumglow-will-solana%E2%80%99s-performance-survive-quantum-computing).

Quantumglow keeps Alpenglow's voting rules and changes how signatures are made and counted:
- **One-time signatures.** BLS aggregate signatures are replaced by hash-based one-time signatures (WOTS-TS, organized as "Ax" keys, 14 per validator and slot).
- **Weak and strong certificates.** One-time signatures can't be aggregated, so nodes don't forward full certificates. A node that sees a certificate's votes records a *weak* certificate and sends a small *approval*. Approvals from 60% of stake make it *strong*.
- **Block commitments.** Shred signatures are replaced by block commitments sent through Rotor's relays.
- **Post-quantum relay keys.** Relay keys are agreed with ML-KEM-768.

Rattleglow implements this in Rust, as a fork of the Alpenglow reference implementation ([qkniep/alpenglow](https://github.com/qkniep/alpenglow)). It also checks the paper's safety and liveness arguments in AnTT, the proof assistant of [Rattle](https://github.com/anthropics/rattle).

## What is proved

The proofs are in [`proofs/`](../proofs/README.md). They are about **models** of the protocol: records whose fields are the protocol's rules, stated as hypotheses about what correct nodes do. They are not proofs about the Rust code. Every model is assumed to satisfy Assumption 1: byzantine validators hold less than 20% of stake. No proof uses an axiom, and `antt report` lists what each verdict rests on: AnTT's kernel and its native arithmetic.

| Result | AnTT name | Model it holds in |
|---|---|---|
| Lemma 66: a recorded weak certificate has votes from correct validators holding more than its threshold minus 20% | `Certs.weak_cert_has_correct_voters` | One certificate's execution (`Execution`) |
| No two conflicting certificates with thresholds of 60% are both recorded (the step from Lemmas 24 and 26) | `Certs.no_conflicting_weak_certs` | `Execution` |
| No one-time key signs two different hashes; a budget within each kind's keys is never refused | `Keys.no_key_signs_twice`, `Keys.keys_suffice` | The Ax signer for one slot |
| Lemma 48: at most four blocks of a slot have notar-fallback certificates, and a correct node casts notar-fallback votes for at most three | `Fallback.certs_le_four`, `Fallback.fallback_votes_le_three` | One slot's votes (`Slot`) |
| Theorem 3 (safety): finalized blocks lie on one chain | `Safety.safety` | One execution across slots, with Votor's rules as hypotheses (`Run`) |
| WOTS-TS target sum: one signature's chain values sign only the signed positions | `Wots.non_domination`, `Wots.forgery_repeats_positions` | Position vectors only |
| Lemma 71: all correct nodes set the timeout of every slot, and reach ParentReady for every leader window | `Liveness.every_timeout`, `Liveness.all_parent_ready` | The state once every message between correct nodes has arrived (`Live`) |
| Lemmas 69 and 72: after GST, a strong certificate or ParentReady reaches every correct node within 2Δ | `Timing.ready_spreads`, `Timing.window_ready` | One leader window in time (`Timing`, `Window`) |
| Theorem 4: after GST, in a window with a correct leader whose blocks Rotor delivers, all correct nodes vote for the leader's blocks and record their fast-finalization certificates | `Timing.correct_leader_finalizes` | `Timing`, `Window` |

Each model also has an example execution that meets all its hypotheses, with a byzantine validator. So no theorem holds merely because its hypotheses can't be met. The Slot example is the paper's own Example 49, in which four blocks of one slot are all notarized-fallback, so Lemma 48's bound is reached. Another example shows the three protocol models can hold of one execution together (`JointExample`). That one model's hypotheses imply another's is not proved.

### Votor's decision core, in Rattle

One part of the code is also proved, as a copy in Rattle. [`rattle/votor/`](../rattle/votor/README.md) holds a Rattle copy of `VotorCore`, the pure core of the votor. The copy has four properties:
- Every vote it asks the signer for is allowed by a history of what it received and cast.
- Each of its event handlers keeps an invariant that ties its state to that history.
- An execution whose correct nodes run it meets the votor's hypotheses of `Run`, so Theorem 3 holds of it (`Bridge.votor_safety`).
- It never panics, on any input its contracts allow.

The pool, the blockstore, the signer and the deployment (windows of 4 slots) stay hypotheses there. The Rust votor is tested against the copy on every sequence of two events.

[`rattle/ax/`](../rattle/ax/README.md) holds a Rattle copy of the Ax verifier: SHA-256, WOTS-TS verification and the Merkle path check, put together as `AxSignature::verify_with_proof` does. It is proved never to panic on any input. What it computes is only tested, as AnTT has no specification of SHA-256: it agrees with the Rust verifier on the conformance vectors and on 2,380 valid and tampered cases.

## What the models assume

Full lists are in [`proofs/README.md`](../proofs/README.md); in plain words:

- **Safety (`Run`).**
  - A correct node casts one notarization or skip vote per slot. For a leader, whose block commitment counts as a notarization vote, this holds of the code because the signer refuses the second vote (D17, D24).
  - It casts fallback votes only after the paper's SafeToNotar and SafeToSkip conditions.
  - It votes to notarize a block only after voting for its parent in the slot before, or, in a window's first slot, after ParentReady.
  - It finalizes only after recording the notarization certificate of the block it voted for.
  - It records a certificate only once the votes, or approvals from 20% of stake, exist. A message arrives after it is sent.
- **Liveness without timing (`Live`).** Once its condition holds, a correct node does what Votor and the pool say. For example, it votes after a timeout, casts fallback votes when SafeToNotar or SafeToSkip hold, and approves the weak certificates it records. Every message between correct nodes eventually arrives. At the start, every correct node sets the timeouts of the first window, as the code does (D25).
- **Liveness with timing (`Timing`, `Window`).**
  - After GST, messages between correct nodes take at most Δ. Rotor delivers a correct leader's block in less than 2Δ.
  - ∆timeout is at least 4Δ, which covers the paper's and the code's 4Δ (D23).
  - Correct nodes set a window's timeouts at their first ParentReady for it. That they all do is Lemma 71, taken here as a hypothesis.
  - A node handles an event when it arrives, on one global clock.

## What is only tested

The models are linked to the Rust code by tests, not proofs. The main ones:

- The Rust votor is driven with random event sequences and checked against the rules of `Run` and `Live` (`consensus::votor::tests`). On a paused clock, it is also checked against `Window`'s rules: timeouts fire at the paper's times.
- Votor's decisions are also checked against the rules of `Run` and `Live` on *every* sequence of up to three events, over two leader windows and two candidate blocks per slot, with a signer that may refuse any vote (`consensus::votor::exhaustive`).
- The pool is checked in a randomized one-slot simulation. It has up to 2 of 11 validators byzantine, an equivocating leader and random message order. The checks cover the safety lemmas, and, once all messages have arrived, `Live`'s duties (`pool::adversarial_tests`).
- `just mutation-check` plants bugs one at a time in the pool and the votor, and confirms the tests catch each one.
- The signer model and the Rust signer pick the same keys on a shared request sequence (`crypto::ax::tests::matches_the_proved_model`).
- Local clusters keep finalizing for 60 s with crashed nodes, and with 1 or 2 of 11 validators byzantine. Every correct node's finality proof verifies.
- Fuzzing: arbitrary bytes deserialized as messages, shreds and finality proofs never panicked.
- Conformance vectors fix the bytes of WOTS-TS and Ax signatures, signed messages and relay keys from fixed seeds ([`vectors/`](../vectors/README.md)).

The votor also has an early timeout for a crashed leader, which the timed model lacks. Theorem 4 covers the code only when the leader's first shred arrives before that timeout fires (D23).

## What is not claimed

- Liveness of the Rust code. Its rules are tested against the models only on samples, and the pool's timing, Rotor's latency and the network's are not tested at all.
- Correctness of the networking layer, constant-time signing, or readiness for production use.
- On-chain commitment of Ax roots, and epoch changes. Keys are exchanged over the network and checked against roots, but the roots come from a file and there is one epoch (D5).
- That a quantum adversary cannot slow dissemination. Forged relay-key handshakes change no key, but flooding them can delay pairs that have no key yet (D11).
- Any latency measured on a real network.
- Anything proved about the Rust code itself. Rattle proves a copy of the votor's decision core, and that a copy of the Ax verifier never panics. The Rust code is only tested against those copies. Nothing else of the node is in Rattle.

## Notes on the paper

Checking the proofs turned up six places where the paper's arguments need something they don't state, or read a definition differently from a proof that uses it:
1. Lemma 39 needs every correct node to have voted, which its proof doesn't show.
2. Theorems 2 and 4 allow a tie between a block and its timeout.
3. Theorem 2's SafeToNotar and SafeToSkip cases differ from Definition 16.
4. A leader's block commitment can break Lemma 22.
5. Lemma 71's induction has no stated start.
6. The genesis block needs exceptions to Definition 15 and Algorithm 2.

In each case the theorem holds with the reading taken here. [`docs/paper-notes.md`](paper-notes.md) states each one as a question for the authors. None is confirmed.

## Reproducing

From a clone of this repository, with Rust (stable, plus nightly for formatting and fuzzing) and [`just`](https://github.com/casey/just):

```bash
just proofs
```

This checks every proof from scratch and fails on any hole. The first run fetches Rattle at the pinned commit and builds AnTT, which takes about 20 minutes and 4 GB of memory; later runs take seconds.

`just votor-logic` checks the Rattle votor's rules and the bridge to `Run` in the same way. `just rattle` builds the Rattle votor, which checks every proof of its contracts, and tests the Rust votor against it. It needs Rattle's compiler, whose build takes hours and about 30 GB of memory.

```bash
just test-ci
```

This runs the unit, doc, smoke and sequential tests, including the votor and pool tests against the models.

```bash
just test-slow
```

This adds the long tests marked ignored: many runs of the pool simulation, the local-cluster liveness and adversarial tests, the network simulation's and Rotor sampling's slow tests, and the repair of a large block.

```bash
just mutation-check
```

This plants each known bug and checks that a test catches it. It takes over 30 minutes.

```bash
just fuzz
```

This runs each fuzz target for 30 s.

`just check` runs formatting, lints, documentation, dependency and license checks, the fuzz build and `test-ci` together.
