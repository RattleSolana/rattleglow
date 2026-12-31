# Votor's decision core in Rattle

`src/lib.rt` is a copy of `VotorCore` (`src/consensus/votor/logic.rs`) in [Rattle](https://github.com/anthropics/rattle), with contracts. Rattle proves that the copy meets them. `bridge/` then shows that an execution whose correct nodes run it is a `Run`, the model of `proofs/src/Safety.antt`, so Theorem 3 (`safety`) holds of it. This is step 4 of [docs/phase3.md](../../docs/phase3.md).

The node runs the Rust code. Only the Rattle copy is proved. The Rust code is tested against it on every sequence of two events (`just rattle`; see [CLAIMS.md](../../CLAIMS.md)).

## Layout

| Path | What it is | Checked by |
|---|---|---|
| `logic/` | The votor's rules in AnTT, without the code. `History` is what a votor received and cast, and which votes a history allows (`allowed`, `valid`). `FirstRound`, `Final`, `Fallbacks` and `Parents` prove what each votor field of `Run` asks, for one valid history. `State` is the invariant that ties the votor's state to its history. | `just votor-logic` |
| `src/lib.rt` | The port, with its contracts. | `bazel build //:votor` (`just rattle`) |
| `specs/` | How the contracts see the votor's state: the slot map read as `votor_logic.State`'s slots, the events that each handler needs to have arrived, and what the helpers promise. | the same build |
| `proofs/` | Answers to the goals that Rattle's default tactic leaves, and loop invariants (`Invariants.antt`). | the same build |
| `bridge/` | `Bridge.run_of`, from the votors' histories to `Run`, and `Bridge.votor_safety`, Theorem 3 for such executions. | `just votor-logic` |
| `replay/` | A binary that reads a transcript's input and prints the votor's output, for the differential test. It only reads and prints, and it is the one target built with `proved = False`. | `just rattle` |

## What is proved

`Effects::cast`, the votor's only way to vote, requires the vote to be `allowed` by the history, whether the signer then signs it or refuses it. It then appends the vote and the signer's answer to the history. The history is a ghost field of `Effects`.

- `VotorCore::new` starts with the invariant `specs.Inv` and the empty history.
- `handle_pool_event`, `handle_blockstore_event` and `handle_timeout` each keep `specs.Inv`. The first part of `specs.Inv` is `valid (history fx)`: every vote in the history was allowed when it was cast.
- `logic/` proves that a valid history meets the votor's side of `Run`: one first-round vote per slot, and parents as Algorithm 2, line 11 and Definition 15 ask. It also proves that a finalization vote follows the block's notarization vote and notarization cert, never shares a slot with a fallback vote, and that fallback votes follow `SafeToNotar` or `SafeToSkip`.
- `bridge/` builds a `Run` from those histories. The fields it builds are `first`, `notar_signed`, `skip_signed`, `final_no_fallback`, `final_no_skip_fallback`, `final_notarized`, `safe_to_notar`, `safe_to_skip`, `notar_in_window` and `notar_after_parent_ready`. The rest of `Run` (blocks, certs, what signatures mean, and the pool's views) is taken as given (`Bridge.Env`).

The crate is `#![never_panics]`: no function of it panics on any input that meets its `requires`, and no arithmetic overflows. Nothing is assumed beyond Rattle's and AnTT's trusted base: no axioms, holes or unanswered goals.

## Hypotheses

These are not proved. They are the fields of `Bridge.Votors`, plus what each handler `requires` of its caller.

- **The caller.** Before a handler runs, the event that the handler needs is already in the history (`requires arrived`):
  - for a block, the block itself;
  - for ParentReady, the ParentReady event;
  - for a notarization cert, the cert;
  - for SafeToNotar and SafeToSkip, that event.

  Between handler calls, the history only gains received events. `State.inv_received` proves that this keeps the invariant.
- **The signer** (`signs_notar`, `signs_skip`, `signs_final`, `signs_notar_fallback`, `signs_skip_fallback`). A correct node's signed votes are exactly the votes its votor cast that the signer signed.
- **The blockstore** (`blocks`). A block arrives with its own slot and parent.
- **The pool** (`notar_certs`, `parent_readies`, `safe_to_notars`, `safe_to_skips`, `view_genuine`). What each event means in `Run`'s terms:
  - a notarization cert event means the node recorded the weak cert;
  - ParentReady means Definition 15's certs;
  - SafeToNotar and SafeToSkip mean Definition 16's conditions on the pool's view;
  - the view holds a correct validator's own first-round vote, or none (Definition 12).
- **The deployment** (`windows`, `genesis_hash`). Leader windows have 4 slots, and the genesis block's hash is 0. A history names a block by its number in `Run` (D28).

## Not claimed

- Anything about the Rust code beyond the differential test, which covers every sequence of two events but not longer ones.
- Anything about the async shell around the core, the timers, or the signer's own code.

## Building

`just votor-logic` checks `logic/` and `bridge/` with AnTT. `just rattle` builds the crate and the replay binary, which checks every proof, then runs the differential test. It needs a Rattle checkout at the Justfile's `rattle_rev` in `.rattle`, with its compiler built. That takes hours and about 30 GB of memory.
