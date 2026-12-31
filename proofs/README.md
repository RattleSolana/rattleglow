# Proofs

Machine-checked proofs, in [AnTT](https://github.com/anthropics/rattle/tree/main/antt), of parts of the safety argument in Section 5.5 of the Quantumglow white paper (v1.2), and of the liveness argument of Section 5.6. They are about a model of the protocol, not about the Rust code in `src/`.

```sh
just proofs
```

The first run fetches Rattle at the commit pinned in the `Justfile` and builds AnTT, which takes about 20 minutes and 4 GB of memory. After that, checking takes about a second. `just proofs` checks with `--no-cache`, so every declaration, including those of AnTT's standard library, is checked again, and fails on any hole. No proof uses an axiom. `antt report --no-cache src` lists what the verdict rests on: AnTT's kernel and its native arithmetic.

## What is proved

| Theorem | File | Says |
|---|---|---|
| `correct_voters` | `src/Certs.antt` | Lemma 21, and case i of Lemma 66: if votes of θ% of stake exist, correct validators holding more than (θ − 20)% of stake cast them |
| `weak_cert_has_correct_voters` | `src/Certs.antt` | Lemma 66 for weak certs: if a correct node recorded a weak cert, by votes or by approvals, correct validators holding more than (θ − 20)% of stake cast its votes |
| `strong_cert_has_weak` | `src/Certs.antt` | A correct node that records a strong cert has recorded the weak cert by then (Definitions 61 and 63) |
| `no_conflicting_weak_certs` | `src/Certs.antt` | Two weak certs with thresholds of at least 60%, whose votes no correct validator casts both, are never both recorded by correct nodes. This is the step Theorem 3 takes from Lemmas 24 and 26: at most one block per slot is notarized, and no slot is both finalized and skipped |
| `signers_le_correct_and_byzantine`, `signer_of_positive`, `exclusive_le` | `src/Stake.antt` | Stake sums over a list of validators, by induction on the list |
| `no_key_signs_twice` | `src/Keys.antt` | In any run of the signer, from any used keys, no one-time key signs two different hashes |
| `keys_suffice`, `never_refused` | `src/Keys.antt` | The key budget: if the requests of a kind sign no more different hashes than the kind has keys (Table 14, D2), the signer refuses none of them, except a notarization vote after a skip vote of the slot or the other way round. Kinds without that exclusion are never refused |
| `never_notar_and_skip` | `src/Keys.antt` | A run never signs both a notarization vote and a skip vote of the slot |
| `within_slot`, `disjoint` | `src/Keys.antt` | The key ranges of the nine kinds don't overlap and fit in the slot's 14 keys |
| `no_five_notarized_fallback`, `certs_le_four` | `src/Fallback.antt` | Lemma 48: under Assumption 1, no five distinct blocks of a slot all have notar-fallback certs, so distinct notar-fallback-certified blocks number at most four |
| `no_four_fallback_votes`, `fallback_votes_le_three` | `src/Fallback.antt` | From Definition 16: a correct node casts notar-fallback votes for at most three distinct blocks of a slot |
| `no_other_notarization`, `two_fallback_votes` | `src/Fallback.antt` | The step Lemma 46's proof rests on: if a correct node casts notar-fallback votes for three blocks, no correct validator voted to notarize any other block of the slot. And the inequality of Lemma 47: one with votes for two blocks implies σ + ν + ν′ ≥ 80% − f |
| `fallback_votes_never_refused`, `fallback_approvals_never_refused` | `src/Fallback.antt` | Under Assumption 1, a correct validator's signer refuses none of its notar-fallback votes, if it asks only for votes it casts, and none of its notar-fallback approvals, if it asks only to approve blocks with notar-fallback certs. Blocks may repeat. This joins Lemma 48 to `keys_suffice`. `consensus::votor::tests::notar_fallback_budget` drives the Rust votor with such requests and checks that each is signed, and that a block beyond the budget is refused |
| `safety` | `src/Safety.antt` | Theorems 1 and 3 (safety): under Assumption 1, if correct nodes finalize blocks `b` and `b'` (by fast-finalization, or by finalization and notarization certs) with `slot b ≤ slot b'`, then `b` is an ancestor of `b'`. On weak certs, which Lemma 66 ties to votes (`cert_votes`) |
| `descends` | `src/Safety.antt` | Lemmas 32 and 33 together: every block in the slot of a finalized block or later whose notarization or notar-fallback votes of 60% exist, or that correct validators with more than 40% of stake voted to notarize, descends from the finalized block. By induction over slots |
| `fast_guard`, `slow_guard`, `guard_backed_conflict`, `guard_skip_conflict` | `src/Safety.antt` | Lemmas 23 and 28: in the slot of a fast- or slow-finalized block, no other block has notarization or notar-fallback votes of 60% of stake, and the slot has no skip votes of 60% |
| `notar_conflict`, `one_notarized`, `finalized_notarized` | `src/Safety.antt` | Lemmas 25, 26 and 27 |
| `fallback_has_voter`, `support_voter`, `support_cases`, `parent_support` | `src/Safety.antt` | Lemmas 29, 30 and 31: a block with notar-fallback cert votes has a correct notarization voter, and, outside the first slot of its window, a parent in the slot before with the same support |
| `nothing_in_slot_zero` | `src/Safety.antt` | No block of slot 0, the genesis block's, is notarized |
| `non_domination`, `dominating_sum_grows`, `forgery_repeats_positions` | `src/Wots.antt` | The WOTS-TS target-sum lemma: a position vector that dominates another (same length, each position at least as high) and has the same sum is that vector, and any other dominating vector has a larger sum. So from one signature, the chain values that walking forward reaches give a valid signature only on positions equal to the signed ones |
| `two_signatures_forge` | `src/Wots.antt` | Why a key signs once: two signatures on positions [0, 2] and [2, 0] together reveal [0, 0], from which walking forward reaches [1, 1], another vector with the target sum |
| `every_timeout` | `src/Liveness.antt` | Lemma 71: under Assumption 1, all correct nodes set the timeout of every slot. In a model of what an execution eventually reaches, with Votor's rules as hypotheses, starting from the timeouts of window 0 (D25) |
| `first_parent_ready` | `src/Liveness.antt` | The start of Lemma 71's induction: from the timeouts of window 0, all correct nodes emit ParentReady for window 1 |
| `all_parent_ready`, `all_timeouts` | `src/Liveness.antt` | The induction of Lemma 71: once all correct nodes emit ParentReady for one leader window, they emit it for every later window, and set the timeout of every slot from that window on |
| `next_parent_ready` | `src/Liveness.antt` | Lemma 70 (and 41): if all correct nodes emitted ParentReady for a window and set its timeouts, all emit ParentReady for the next window |
| `slot_certified` | `src/Liveness.antt` | Lemma 40: then each slot of the window has a skip cert, or a notar-fallback cert of one of its blocks, at every correct node |
| `fallback_certified`, `certify`, `no_other_notarized` | `src/Liveness.antt` | Lemma 39, by induction along the window, and Lemma 25: if all correct validators voted in the window's slots, a block that correct validators with more than 40% of stake voted to notarize gets a notar-fallback cert at every correct node |
| `skip_certified`, `not_over` | `src/Liveness.antt` | Lemmas 38 and 37: if all correct nodes set a slot's timeout, and no block of the slot has notarization votes of correct validators with more than 40% of stake, no correct node adds ItsOver and all record the skip cert |
| `strong_everywhere` | `src/Liveness.antt` | Lemma 68: a weak cert all correct nodes record becomes a strong cert at all of them |
| `heavy_or_light` | `src/Liveness.antt` | Some block of a slot has notarization votes of correct validators with more than 40% of stake, or none has, found by looking at the validators' votes |
| `skipper_live`, `skipper_timeouts` | `src/Liveness.antt` | A minimal execution that meets every hypothesis of `Live`: one correct validator with all stake skips every slot |
| `live`, `live_timeouts`, `live_parent_ready`, `live_ready_on_block` | `src/LiveExample.antt` | An execution with a byzantine validator that meets every hypothesis of `Live`: two correct validators notarize every slot's block while the byzantine one votes to skip and signs everything; SafeToSkip fails on a real count, `every_timeout` and `first_parent_ready` apply, and window 1 is ready through a strong notar-fallback cert of a block |
| `correct_leader_finalizes` | `src/Timing.antt` | Theorem 4 (Theorem 2 of Alpenglow for Quantumglow): under Assumption 1, in a leader window with a correct leader whose timeouts no correct node set before GST, and in which Rotor succeeds, all correct nodes vote to notarize the leader's blocks and record their fast-finalization certs. In a model of one window in time, with Votor's, the pool's and Rotor's rules as hypotheses |
| `slot_done`, `all_done`, `chain_down` | `src/Timing.antt` | The proof's steps: each correct node votes for the leader's block of each slot by `set + 4Δ + (i − 4k + 1)·∆block`, before its Timeout(i); a skip vote would need a cause, and by induction over the node's events none can come first |
| `window_ready` | `src/Timing.antt` | Lemma 72: once a correct node sets a window's timeouts after GST, at time `t`, all correct nodes emit the same ParentReady and set the timeouts by `t + 2Δ` |
| `ready_spreads`, `strong_spreads` | `src/Timing.antt` | Lemma 69: a strong cert, and so a ParentReady event, that one correct node has at time `t` after GST, all correct nodes have by `t + 2Δ` |
| `steady_timing`, `steady_window`, `steady_finalizes` | `src/Timing.antt` | A minimal example that meets every hypothesis of `Timing` and `Window`: one correct validator with all stake leads a window |
| `timing`, `window`, `bob_finalizes` | `src/TimingExample.antt` | A window with a byzantine validator that meets every hypothesis of `Timing` and `Window`, with ∆timeout = 4Δ, GST after time 0, nodes setting the timeouts at different times and receiving blocks at different times, and the byzantine validator voting to skip every slot; `correct_leader_finalizes` applies |
| `tests_le`, `sum_split`, `byzantine_parts_le` | `src/Sums.antt` | Sums of stake over several tests: if each validator passes at most `m` of them, the sum is at most `m` times the stake |
| `pigeonhole` | `src/Lists.antt` | Distinct elements all taken from a list are at most as many as the list |
| `signer_run`, `signer_refusals` | `src/Examples.antt` | The model, run on one sequence of requests, picks keys 1, 2, 1, 3, 9 and 12, and refuses a fourth notar-fallback vote and a notarization vote after a skip vote. `crypto::ax::tests::matches_the_proved_model` runs the same sequence through the Rust signer and checks that it does the same |
| `example`, `trio`, `trio_voters` | `src/Examples.antt` | Executions that meet every hypothesis of `Execution`, so the theorems above are not true merely because their hypotheses contradict each other. In `trio`, a correct node that did not vote records the cert from approvals alone, one of them from a byzantine validator that never recorded it, and Lemma 66 applies |
| `table10_slot`, `table10_assumption`, `table10_four_certs` | `src/Examples.antt` | Example 49 and Table 10 of the paper as a `Slot`: under 7/45 byzantine stake, four blocks of one slot all get notar-fallback certs, so the bound of Lemma 48 is reached |
| `example_run`, `example_finalized`, `example_safety` | `src/Safety.antt` | A minimal execution for `Run`: one correct validator with all stake votes to notarize and finalize block 1 |
| `joint_run`, `joint_live`, `joint_timing`, `joint_window`, `joint_agrees`, `joint_safety`, `joint_timeouts`, `joint_finalizes` | `src/JointExample.antt` | One execution, with a byzantine validator, that meets `Run`, `Live`, `Timing` and `Window` together, with their shared parts equal; safety, Lemma 71 and Theorem 4 all apply to it |
| `example_run`, `finalized_one`, `finalized_two`, `example_safety` | `src/RunExample.antt` | An execution with a byzantine validator that meets every hypothesis of `Run`: the byzantine validator signs a notarization and a skip of one slot, and finalizations; two correct validators finalize blocks 1 and 2, and `safety` gives that block 1 is an ancestor of block 2 |

## The model

- **Validators** are a list of records: stake, whether the validator is correct, and which statements it signed (`Validator` in `src/Stake.antt`). Stake sums are computed over the list. Assumption 1 is `100 · byzantine stake < 20 · total stake`.
- **Signatures.** "Votes of θ% of stake exist" means validators holding θ% signed the vote. A node can only see signatures that exist, so this is what a node seeing the votes implies.
- **An execution** of one cert (`Execution` in `src/Certs.antt`) gives the time each node recorded the weak cert, and which approvals each node received before each time. Its fields state the protocol rules the proof relies on, as hypotheses:
  - Definition 61: a correct node records the weak cert only after seeing its votes, or approvals from 20% of stake;
  - Definition 62, and that a message arrives after it is sent: a correct node's approval reaches others only after it recorded the weak cert, strictly earlier. For a notar-fallback cert, whose approvals include NotarApprovals (D8), this needs a correct node to record a block's notar-fallback cert no later than its notarization cert, which Definition 11 gives (D26).
- `no_conflicting_weak_certs` also takes as a hypothesis that no correct validator signs both votes, which Votor guarantees for two notarizations in one slot, and for a finalization and a skip in one slot.

### The signer

`src/Keys.antt` models `AxSigner::sign` in `src/crypto/ax.rs` for one slot, following the code: the used keys map each key index to the hash it signed. A message of a kind gets the first key of the kind's range that is unused or has already signed the same hash, and a notarization vote is refused once the skip vote's key is used, and the other way round. Hashes are numbers, and the 0-bit messages sign hash 0, as the code signs the all-zero hash for them. A run is the signer asked to sign a list of requests in turn.

Not modelled: keys of other slots (each slot's keys are separate in the code too), the used-key log and restarts (tested, see `CLAIMS.md`), forgetting old slots, and the refusal after a failed log write, which only adds refusals.

`keys_suffice` takes the budget as a hypothesis: the hashes requested with a kind are all in a list no longer than the kind's capacity. For notar-fallback votes (3) and notar-fallback approvals (4), `Fallback.antt` proves it for a correct validator, below. A request's hash is the block's: the votor asks to sign a notar-fallback vote on each `SafeToNotar(block)` event, and an approval on each `Approve` event, which the pool emits for certs it recorded. For every other kind, a correct validator signs at most one message per slot.

### Notar-fallback votes and certs

`src/Fallback.antt` proves Lemma 48 for one slot, with the steps of Lemmas 46 and 47 that its proof uses. Its `Slot` record states, as hypotheses:

- the first-round vote each correct validator cast, one skip or notarization vote (`first`), and that its notarization signatures are that vote (`notar_signed`);
- for each correct node, the vote of each validator it counted when it cast its last notar-fallback vote (`view`). Definition 12: a pool keeps one first-round vote per validator. As signatures can't be forged, a correct validator's vote in a view is the one it cast, or missing (`view_genuine`);
- Definition 16: a correct node casts a notar-fallback vote for a block only once SafeToNotar holds for it (`safe_to_notar`). Its conditions only grow as the pool does, so they still hold in the last view. That monotonicity is part of the hypothesis.

A notar-fallback cert for a block (`Cert`) is taken as notarization or notar-fallback signatures of 60% of stake, which a cert carries. Byzantine validators may sign anything. Stake is in integers, scaled by 5 or 100, so 20% of stake is `5 · s ≥ total`.

The proof of Lemma 48 follows the paper's: for five certified blocks, draw an edge between two blocks when a correct node voted notar-fallback for both. A script listed the 46 cases that cover the 1,024 graphs on five blocks, and `classify` checks each one. Every case has four blocks with no edge between them, or a triangle and two blocks outside it, or two disjoint edges. Each of the three ends in a contradiction from linear arithmetic over the facts above (`star_absurd`, `triangle_absurd`, `disjoint_edges_absurd`).

### Votor across slots

`src/Safety.antt` proves Theorem 3. Its `Run` record is one execution across slots: blocks are numbers with a slot and a parent, slots have leader windows (a slot is first in its window if it is slot 0 or the slot before is in an earlier window), and the genesis block is in slot 0. Each cert has an `Execution` (above), so a cert a correct node recorded has its votes (Lemma 66, `cert_votes`). The cert's votes are those of Definition 11: a notar-fallback cert counts notarization and notar-fallback votes, a skip cert skip and skip-fallback votes (`either_notar`, `either_skip`). The protocol rules for correct nodes are hypotheses:

- Lemma 22: each correct validator casts one first-round vote per slot, a notarization or a skip (`first`), and its notarization and skip signatures are that vote (`notar_signed`, `skip_signed`). For a leader, whose block commitment is a notarization vote (Definition 53), this holds of the code because its signer refuses a notarization vote after a skip vote (D17); the paper's rules alone don't give it (D24);
- pool views, as in `Fallback.antt`: what a node counted when it cast its fallback votes of a slot, a correct validator's vote there being the one it cast or missing (`view`, `view_genuine`);
- Lemma 24: a correct node does not cast a finalization vote and a notar-fallback or skip-fallback vote in one slot (`final_no_fallback`, `final_no_skip_fallback`);
- Algorithm 2, line 19: a correct node casts a finalization vote only after voting to notarize a block of the slot whose notarization cert it recorded (`final_notarized`);
- Definition 16: a notar-fallback vote only after SafeToNotar in the view, and, outside the first slot of the window, a notarization, notar-fallback or fast-finalization cert of the parent (`safe_to_notar`; the Rust pool accepts a fast-finalization cert too, and asks for the parent's cert in every slot); a skip-fallback vote only after SafeToSkip, read as: skips and notarizations of blocks other than any one block hold 40% of stake in the view (`safe_to_skip`);
- Algorithm 2, line 11: outside the first slot of a window, a notarization vote only after voting to notarize the parent, which is in the slot before, or with the genesis block as parent (`notar_in_window`), as in the first window; in the first slot, only after ParentReady: a notarization or notar-fallback cert of the parent, unless it is the genesis block, skip certs of the slots between, and the parent in an earlier slot (`notar_after_parent_ready`). ParentReady takes strong certs, and `strong_cert_has_weak` gives the weak ones.

A block is finalized when a correct node recorded its fast-finalization cert, or the finalization cert of its slot and its notarization cert (Definition 14).

How the rules relate to the code:

- The votor's rules (Lemma 22, Lemma 24, Algorithm 2 lines 11 and 19, and that fallback votes follow `SafeToNotar` and `SafeToSkip`) are checked against the Rust votor by `consensus::votor::tests::follows_proved_rules`, on random event sequences, and by `consensus::votor::exhaustive` on every sequence of up to three events. `just mutation-check` plants 8 bugs breaking them and confirms the test catches each.
- The same votor rules are proved of a Rattle copy of the votor's decision core: `rattle/votor/bridge` builds a `Run` from the histories of correct nodes that run it (`Bridge.run_of`), with the pool, the blockstore, the signer and the deployment as hypotheses ([`rattle/votor/README.md`](../rattle/votor/README.md)). The Rust votor is tested against that copy on every sequence of two events.
- The pool's rules (Definition 16's conditions for `SafeToNotar` and `SafeToSkip`) are checked by `pool::adversarial_tests`.
- ParentReady in the Rust pool comes only from strong notar-fallback and skip certs, as `notar_after_parent_ready` assumes. Upstream Alpenglow also takes it from finalized blocks; this repository dropped that path so that the proof covers the code (D21 in `DECISIONS.md`), and `pool::tests::no_parent_ready_upon_finalization` checks it.

The votor's rules in `Live` (`timeouts_set`, `votes_on_timeout`, `skip_fallback_on`, `notar_fallback_on`, `its_over_notarized`) are checked against the Rust votor by `consensus::votor::tests::follows_proved_rules` and `parent_ready_leads_to_votes_in_its_window`; `just mutation-check` plants 5 bugs breaking them and confirms the tests catch each. The pool's (`records_weak`, `approves_recorded`, `records_strong`, and that `SafeToNotar`, `SafeToSkip` and ParentReady are sent once their conditions hold) are checked by `pool::adversarial_tests` once every message of a run has arrived, in one slot; `just mutation-check` plants 4 bugs breaking them.

### WOTS-TS

`src/Wots.antt` is about position vectors only: lists of numbers, compared position by position. Its link to the signature scheme is an argument, not a theorem: a signature reveals each hash chain at its position, and as the chain hash is one-way, the values anyone can compute from it are those at the same or higher positions, which is `Dominates`. `crypto::wots::positions` accepts a vector only if it sums to `TARGET_SUM` (781), and `verify` walks each revealed value to its chain's end. Together with `forgery_repeats_positions`, a forger holding one signature has to find another message, randomness and counter that hash to exactly the signed positions. That the hash is one-way, and that finding such a message is infeasible, are assumptions about SHA-256, not proved.

### Liveness without timing

`src/Liveness.antt` proves the part of Section 5.6 that needs no clock: Lemmas 36 to 40 on weak certs (as the paper adapts them), Lemma 68, Lemma 70 and Lemma 71. Its `Live` record is what an execution eventually reaches, once every message between correct nodes has arrived, as it does after GST. It reuses the blocks, votes and certs of `Safety.antt`, with each cert's `Execution` for Lemma 66. Leader windows are four slots long, as in the Rust code. Where `Run` restricts what a correct node may sign, `Live` also says what it does once the conditions hold:

- the genesis block is in slot 0 (`genesis_slot`), and at the start every correct node sets the timeouts of window 0, which builds on it, as `Votor::new` does (`genesis_timeouts`, D25);
- Lemma 22, as in `Run` (D24): one first-round vote per slot and correct validator (`first`), which its notarization and skip signatures are (`notar_signed`, `skip_signed`), and which names a block of its slot (`first_in_slot`);
- eventual delivery: a correct node's pool holds every correct validator's first-round vote (`view_complete`);
- Lemma 34, Algorithm 1, line 12: ParentReady for a window (Definition 64: a strong notar-fallback cert of a block in an earlier slot, or the genesis block, and strong skip certs of all slots between) sets the timeouts of its slots (`timeouts_set`);
- Lemma 36, Algorithm 1, line 6: a node that set a slot's timeout casts a notarization or skip vote in it (`votes_on_timeout`);
- Algorithm 2, lines 19 to 21: ItsOver only after voting to notarize a block whose notarization cert the node recorded (`its_over_notarized`);
- Definition 16: a node that voted to notarize a block of the slot casts a skip-fallback vote once SafeToSkip holds, unless ItsOver (`skip_fallback_on`); a node that voted in the slot, but not for `b`, casts a notar-fallback vote for `b` once SafeToNotar holds and, outside the window's first slot, it recorded the parent's notar-fallback cert or the parent is the genesis block, unless ItsOver (`notar_fallback_on`);
- Algorithm 2, line 11, as in `Run` (`notar_in_window`);
- Definitions 61 to 63: a node records a weak cert once correct validators' votes meet its threshold (`records_weak`), approves each weak notarization, notar-fallback or skip cert it records, the certs Table 18 has approvals for (`approves_recorded`), and holds the strong cert once correct validators' approvals hold 60% of stake (`records_strong`).

Lemma 39's proof needs every correct node to have voted in the slots involved, since SafeToNotar is only emitted after voting (Definition 16); the paper leaves this implicit, and `fallback_certified` takes it as a hypothesis, which Lemma 40 gets from the timeouts (D22). With the timeouts of window 0, `first_parent_ready` gives ParentReady for window 1, and Lemma 71 follows for every slot (`every_timeout`). The timed part, Lemma 72 and Theorem 2, which bound when ParentReady and finalization happen after GST, is in `Timing.antt`, below.

### Liveness with timing

`src/Timing.antt` proves Lemma 69, Lemma 72 and Theorem 4, the timed part of Section 5.6. Time is a natural number on one global clock, and a node acts on an event at the time it arrives, as Theorem 2's proof assumes; Definition 17 reads each node's local `clock()`, so clock drift is not modelled. `Timing` holds the network and the pool:

- the genesis block is in slot 0 (`genesis_slot`);
- partial synchrony: after GST, what a correct node sent by time `t` reaches every correct node by `t + Δ` (`delivered`), and a correct node's approval is received only once sent (`authentic`);
- Definitions 61 and 62: with approvals from 20% of stake in its pool, a correct node records the weak cert and sends its approval (`approves_on`);
- Definition 63: it holds the strong cert exactly when approvals from 60% of stake are in its pool (`strong_on`, `strong_needs`);
- Definition 64: ParentReady for a window is the strong certs of `Ready`, as in `Liveness.antt`.

`Window` holds one leader window `k` with a correct leader:

- Definition 65: `4Δ ≤ ∆timeout` (`margin`), so the paper's 4Δ is covered, and `∆block > 0` (`Δblock_pos`);
- Corollary 35 and Definition 17: a correct node sets the window's timeouts at its first ParentReady for it (`set_ready`, `set_first`). That every correct node does set them is Lemma 71, taken here as a hypothesis: `Liveness.every_timeout` proves it in the untimed model, not in this one; and Timeout(j) fires at `set + ∆timeout + (j − 4k + 1)·∆block`;
- Algorithm 3 and Rotor: the leader builds on the parent of its first ParentReady (`leader_parent`), and every correct node receives the block of slot `i` less than `(i − 4k + 1)·∆block + 2Δ` after it (`rotor`): Definition 65 takes ∆timeout to be more than the latencies, and the strict bound is what lets it be 4Δ (D23);
- a correct node handles events one at a time, at nondecreasing times (`step`, `at`, `at_mono`);
- the only valid block of a slot is the leader's, and correct nodes vote only for valid blocks (`valid`); Algorithm 2, line 11 (`chain`);
- Algorithms 1 and 2: once a correct node received a slot's block, and has ParentReady for its parent (first slot) or voted for the block before it, it has voted in the slot (`notar_by`);
- Algorithms 1 and 2 and Definition 16: a skip vote comes from `trySkipWindow(j)` after Timeout(j) with no vote in slot `j` yet, after SafeToNotar(j, x) with the node's vote in `j` not for `x` and notarizations of `x` from 20% of stake, or after SafeToSkip(j) with the node's vote in `j` a notarization and votes against the leader's block from 40% of stake (`skip_cause`). These conditions are implied by Definition 16's, so the hypothesis is weaker than the paper's rule;
- Table 6: notarization votes from 80% of stake give the fast-finalization cert (`fast_on`).

The proof follows Theorem 2's, with Lemma 72 in place of Lemma 43. It does not need the first correct node: each node's due time is counted from its own timeouts, as the leader emits ParentReady within 2Δ of any correct node.

## How the models relate

There are three models, proved separately:

| Model | Records | Covers | Time |
|---|---|---|---|
| Safety | `Run`, with an `Execution` per cert | Theorem 3: finalized blocks lie on one chain | none: which statements correct nodes sign, and which certs they recorded |
| Liveness without timing | `Live`, with an `Execution` per cert | Lemmas 36 to 40, 68, 70 and 71: every slot's timeout is set and every window gets ParentReady | none: the state once every message between correct nodes arrived |
| Liveness with timing | `Timing` and `Window` | Lemmas 69 and 72, Theorem 4: after GST, a correct leader's window is finalized | one global clock, for one window |

They share the blocks, votes and certs of `Safety.antt`, and `Live` restates `Run`'s rules where both need them (Lemma 22, Algorithm 2, line 11). `src/JointExample.antt` shows the three can hold of one execution together: over one list of validators, one of them byzantine, it gives a `Run`, a `Live`, a `Timing` and a `Window` whose shared parts (blocks, slots, parents, the genesis block, each cert's `Execution`, first-round votes and pool views) are the same, as `joint_agrees` checks, and `safety`, `every_timeout` and `correct_leader_finalizes` all apply to it. What is not proved is that the hypotheses of one model follow from another's: an execution meeting one need not meet the others, and `Timing`'s timed approvals and strong certs are not tied to `Live`'s. In particular, `Window.set_ready` is Lemma 71 taken as a hypothesis, which `Live` proves without time, and `Timing` lets a message arrive at the instant it is sent, which `Execution` does not (D26).

## What is not proved

- That one model's hypotheses follow from another's. `Run` (safety), `Live` (liveness without timing) and `Timing` with `Window` (liveness with timing) are separate records, shown to hold of one execution together only by example; see "How the models relate", below.
- Links between the models and other files that are made by argument only: that a `Fallback.Cert` is what a correct node records as a notar-fallback cert (the premise of `fallback_approvals_never_refused`); that the signer's single key for notarization approvals suffices, which needs Lemma 26 for weak certs (`no_conflicting_weak_certs`) but is not stated for the signer; and that signing is deterministic, which `Keys.find` relies on when a key signs the same hash again (`crypto::wots::sign` derives its randomness from the key and the message).
- That the Rust implementation satisfies these hypotheses. Nothing links the model to `src/`; the tests in `CLAIMS.md` are the evidence for the code.
- That Votor's rules, as stated in `Run`, follow from Algorithms 1 and 2. They are taken as hypotheses, each a reading of one line or definition of the paper, and `consensus::votor` and `consensus::pool` are tested against them, not proved to meet them. The votor's rules are proved of the Rattle copy in `rattle/votor/`, not of the Rust code.
- That the Rust pool emits `SafeToNotar` and `Approve` only when the model's hypotheses say it may. The pool's tests check this, see `CLAIMS.md`.
- That the Rust signer is the modelled one beyond the shared request sequence of `matches_the_proved_model`.
- The security of WOTS-TS itself: one-wayness of the chain hash and hardness of hitting given positions are assumptions about SHA-256 (`src/Wots.antt` proves the combinatorial step only).
- That the Rust code meets `Timing`'s and `Window`'s hypotheses beyond the votor's: `consensus::votor::tests::follows_timed_rules` checks the votor's on a paused clock, but nothing checks the pool's timing, Rotor's latency or the network's. The votor also skips a window early when no shred of its first slot has arrived `4Δ + 10 ms` after ParentReady, a cause of skips `Window` does not have (D23).
