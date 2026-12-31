# Phase 3: Rattle

This page is the handover for Phase 3: building the Rattle compiler and using it to prove that a piece of the node follows the rules the AnTT proofs assume. Read [`docs/overview.md`](overview.md) first, and [`CLAUDE.md`](../CLAUDE.md) for the project's rules, which apply here too.

## Where things stand

- The protocol proofs in [`proofs/`](../proofs/README.md) are checked by AnTT, the proof assistant inside the Rattle project, at Rattle commit `3237c1496bb7566637d2bacf51c67d8c984d4e56` (pinned as `rattle_rev` in the [`Justfile`](../Justfile)). `just proofs` builds AnTT and checks them.
- **Nothing is proved about the code.** The Rust code is linked to the proofs' hypotheses by tests only: `consensus::votor::tests`, `consensus::votor::exhaustive` and `pool::adversarial_tests` (see [`CLAIMS.md`](../CLAIMS.md)).
- The Rattle compiler has never been built for this project: the machines used so far were too small.

Phase 3 closes part of that gap. One thing to know before starting: Rattle cannot verify an existing Rust crate. Its README lists incremental adoption inside a Rust crate graph as an open question. The work is therefore to write a piece of the node again in Rattle, prove that copy, and test it against the Rust original.

## 1. Build the compiler

### Machine

From Rattle's README:
- x86-64 Linux, with a CPU that has AVX2;
- 32 GiB of memory and 12 cores for the bootstrap, which takes 4 to 6 hours (16 GiB is enough to use the compiler afterwards);
- about 10 GB of disk;
- network access.

A rented cloud machine for one day is enough. The built compiler can then be copied to a smaller machine for daily work.

### Tools

- `gcc`, `git`, Bash 4.4 or later, GNU coreutils 8.31 or later (Ubuntu 22.04 or later has all of these).
- [rustup](https://rustup.rs).
- [Bazelisk](https://bazel.build/install/bazelisk), installed so that it runs as `bazel`.
- [`just`](https://github.com/casey/just), for this repository's tasks.

### Steps

```bash
git clone https://github.com/RattleSolana/rattleglow.git
```

```bash
git clone https://github.com/anthropics/rattle.git
```

```bash
cd rattle && git checkout 3237c1496bb7566637d2bacf51c67d8c984d4e56
```

```bash
cd antt && rustup target add x86_64-unknown-linux-musl
```

```bash
cd ../rattle && ./bootstrap.sh
```

Use the pinned commit: the proofs in `proofs/` are checked with that AnTT, and a newer Rattle may not accept them unchanged. `bootstrap.sh` can be silent for an hour, and it prints a harmless note that some functions aren't compiled. The compiler ends up in `rattle/rattle/build/rattle`.

Check that it works, from `rattle/rattle`:

```bash
echo hello | bazel run //tests/programs/cat
```

The first run checks Rattle's standard library and logic, about 5 minutes on 12 cores. Then read Rattle's guide, `rattle/rattle/docs/GUIDE.md`, and its example of a Rattle crate whose contracts refer to a separate AnTT library, `rattle/rattle/examples/exprc/`. That example is the pattern to follow below.

## 2. What to prove

### Target: Votor's decisions

Port `VotorCore` (`src/consensus/votor/logic.rs`, about 400 lines) to a Rattle crate, and prove that every vote it casts follows the votor rules of `Run`. This is the right first target for three reasons:
- It is small and pure: no I/O, no keys, no timers. It talks to the outside only through the `Effects` trait.
- Its rules are already written down twice: as fields of `Run` in `proofs/src/Safety.antt`, and as the assertions of `src/consensus/votor/exhaustive.rs`.
- The exhaustive checks give a ready-made differential test of the Rattle copy against the Rust code.

Suggested layout: a new top-level folder `rattle/votor/` in this repository, a Bazel module set up like Rattle's `tests/outside`, with `src/lib.rt`, `specs/`, `proofs/` and a `BUILD.bazel`. The AnTT library in `proofs/` becomes a dependency of its contracts, as `examples/exprc/logic` is for `exprc`.

The contracts:
1. Keep a ghost history in the specification: the events Votor received and the votes it cast, like the `Monitor` of `exhaustive.rs`.
2. Each handler (`handle_pool_event`, `handle_blockstore_event`, `handle_timeout`) preserves an invariant that ties Votor's state to that history.
3. Each `cast` is allowed by the history:
   - one first-round vote per slot (`first`, `notar_signed`, `skip_signed`);
   - a notarization only after ParentReady, in a window's first slot, or after a vote for the parent, in later slots (`notar_after_parent_ready`, `notar_in_window`);
   - a finalization only after voting for a block whose notarization cert was recorded, and never in a slot with a fallback vote (`final_notarized`, `final_no_fallback`, `final_no_skip_fallback`);
   - a fallback vote only after the matching `SafeToNotar` or `SafeToSkip` event.
4. As a final AnTT theorem: a validator whose votes are those of the Rattle Votor meets those fields of `Run`.

The theorem in step 4 is what lets the project say that the votor, as written in Rattle, meets the safety proof's hypotheses about it. Some of `Run`'s hypotheses are about the pool (what `SafeToNotar` and `SafeToSkip` mean) and the network, not the votor. Those stay hypotheses, and the claim must say so.

What may get in the way, from Rattle's guide ("What is missing"):
- Much of the standard library has no functional contracts yet, and nothing can be proved that depends on what some iterators yield. `std` does have specifications for `BTreeMap` (`library/std/specs/Collections/BTree.antt`), so the port can probably keep its maps.
- If a library function lacks the contract a proof needs, replace it with a loop or a small data structure that has its own contract.

### Then: differential tests

Build the Rattle Votor as a binary that reads events and prints the votes it casts. Then add a test to `exhaustive.rs` that sends the same event sequences to both implementations and compares their votes. Sequences of two events give about 1.5 million cases, which is enough to start. This is the "Differential tests against the Rust code" item of [`PROGRESS.md`](../PROGRESS.md).

### Optional: the Ax verifier

`crypto::wots::verify` with a Merkle path check, in Rattle. Without a specification of SHA-256 in AnTT, the provable claims are safety (no panic or out-of-bounds access on any input) and agreement with [`vectors/`](../vectors/README.md). That is weaker than for Votor, so do it second.

## 3. Rough effort

| Step | Time |
|---|---|
| Building the compiler | One day, mostly waiting |
| Learning enough Rattle to write contracts | A few days |
| Porting `VotorCore` | 1 to 3 days |
| Proving its contracts | 1 to 3 weeks; the least certain step |
| Differential tests and documentation | 1 to 2 days |

## 4. Finishing

- Work on a branch such as `wip/rattle-votor`. Only proofs that check go to `main`; unverified work stays on the branch.
- Wire the build into the `Justfile`, for example as `just rattle`, failing on any unchecked proof or axiom.
- Then update the documents, in this order:
  1. [`CLAIMS.md`](../CLAIMS.md): one row naming exactly what is proved, which fields of `Run` the Rattle Votor meets, and what remains a hypothesis (the pool, the network, and the Rust code, which is only tested against the Rattle copy). Every other public statement comes from this row.
  2. [`DECISIONS.md`](../DECISIONS.md): any reading of the paper or of `Run` taken in the port.
  3. [`PROGRESS.md`](../PROGRESS.md), the README's Phase 3 line, [`docs/overview.md`](overview.md) and [`docs/report.md`](report.md).
- Never describe the result as "fully verified" or "production ready". The running node is still the Rust code; what is proved is the Rattle copy of its decision core.
