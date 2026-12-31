# Rattleglow: an implementation of Quantumglow with machine-checked protocol proofs

*A technical report on an independent research prototype. It is not audited, not for production use, and not an Anza or Solana project. Every result stated here is listed, with the test or proof that supports it, in [`CLAIMS.md`](../CLAIMS.md), which is the authority if the two differ.*

## Abstract

Quantumglow is the post-quantum variant of the Alpenglow consensus protocol, defined in Section 5 of the Alpenglow white paper (v1.2). It replaces BLS aggregate signatures with hash-based one-time signatures, and so has to change how certificates are formed and spread. Rattleglow implements Quantumglow in Rust, as a fork of the Alpenglow reference implementation. It checks the paper's main safety and liveness arguments in AnTT, the proof assistant of Anthropic's Rattle, without axioms. The proofs are about models whose hypotheses are the protocol's rules. The Rust code is linked to these models by tests: randomized tests, exhaustive checks of the votor on every short event sequence, and mutation testing that confirms the tests catch planted bugs. A copy of the votor's decision core in Rattle is proved to meet the safety model's hypotheses about the votor, and the Rust core is tested against it. Checking the proofs turned up six places where the paper's arguments need something they don't state. In each case the theorem holds under the reading given here. In the paper's own latency model, on Solana mainnet stake and ping data, Quantumglow finalizes 3 to 9 ms later than Alpenglow.

## 1. Introduction

A quantum computer that breaks elliptic-curve discrete logarithms would break the signatures most blockchains use, BLS among them. Alpenglow's certificates are BLS aggregates: one short signature stands for the votes of every validator behind it. Hash-based signatures resist quantum attacks, but they are large, and they cannot be aggregated. Section 5 of the Alpenglow white paper shows how to keep Alpenglow's latency without aggregation. That design is Quantumglow.

Rattleglow asks two questions about it:

1. Can Quantumglow be built on a working Alpenglow implementation, and what does it cost?
2. Do the paper's safety and liveness arguments hold when checked by a machine, and how close is the code to the rules those arguments assume?

The answers are a working implementation, proofs of the main theorems in models of the protocol, and a body of tests linking the two. It also has a proved Rattle copy of the votor's decision core, which the Rust core is tested against. It has no proof about the Rust code itself. Section 8 says what is missing.

## 2. Quantumglow in brief

Alpenglow has two parts. **Votor** decides what to vote for: a block is finalized in one round with 80% of stake, or in two rounds with 60%. **Rotor** spreads a block's erasure-coded shreds through stake-weighted relays. Quantumglow keeps Votor's voting rules and changes four things.

- **One-time signatures.** Validators sign with WOTS-TS, a Winternitz one-time signature with a target sum. Each validator holds 14 one-time keys per slot, one for each message it may sign there. The keys are organized as *Ax*: a Merkle tree per validator and epoch, whose root is committed in advance.
- **Weak and strong certificates.** A node that sees enough votes for a certificate records it as *weak*, and sends a small signed *approval* instead of the certificate. Approvals from 60% of stake make the certificate *strong*. ParentReady, which lets the next leader build, needs strong certificates.
- **Block commitments.** Shreds are no longer signed. A leader signs one commitment per block, which counts as its notarization vote, and sends it through Rotor's relays. Validators vote only once the commitment has arrived through enough relays.
- **Authenticated relays.** Each hop of Rotor is authenticated with a pairwise symmetric key, so that unsigned shreds cannot be forged.

## 3. Implementation

Rattleglow starts from the Alpenglow reference implementation ([qkniep/alpenglow](https://github.com/qkniep/alpenglow)), on the branch that adds WOTS-TS and Ax, and completes Quantumglow on it. All interpretations of the paper are recorded in [`DECISIONS.md`](../DECISIONS.md), D1 to D26.

**Signing.** Votes and approvals are signed with Ax (D1, D2). A signer never reuses a one-time key, even across restarts: it records each key in a write-ahead log on disk before it releases a signature (D9). A correct node casts one notarization or skip vote per slot, and the signer enforces it: it refuses the second (D17). The same holds for a leader's block commitment, which the paper does not cover (Section 7, note 4).

**Certificates.** The pool records weak certificates from votes or from approvals by 20% of stake, and strong ones from approvals by 60%, per Definitions 59 to 64. Certificates are never sent. A node instead approves each weak certificate it records (D8, D25). Conflicting approvals and excess fallback votes are flagged as slashable (D7, D18).

**Votor.** Votor is split in two. A pure core, `VotorCore`, makes every decision from the events it is given. A thin shell signs, sends and sets timers for it. The core is what the tests and the bounded model checker drive (Section 5).

**Rotor.** Shreds carry no signature (D12). A slice is rebuilt from the shreds of the Merkle root most relays agree on. Every hop carries a MAC under a key the two peers agreed with ML-KEM-768 and X25519 together. A key is taken only once the peer confirms it with a MAC that only the holder of the ML-KEM secret can compute, so a quantum adversary cannot forge a handshake (D11). Signed handshakes do not fit in one packet: an ML-DSA-44 signature alone is 2,420 bytes.

**Keys on the network.** The `node` binary starts from each validator's Ax root, which stands in for an on-chain commitment. Each node derives its own keys and receives the others' keys through repair, one slot at a time, each with its Merkle path to the root (D5).

**Finality proofs.** A node can bundle the signatures that finalize a block into a proof that anyone holding the validators' roots can check (D14, Section 5.7 of the paper).

## 4. Machine-checked proofs

The proofs are in [`proofs/`](../proofs/README.md). They are written in AnTT, a dependently typed proof assistant, and are checked from scratch by `just proofs`. No proof uses an axiom.

Every result is about a **model**: a record whose fields are the protocol's rules, stated as hypotheses about what correct nodes do. Every model assumes that byzantine validators hold less than 20% of stake (Assumption 1).

| Result | Model |
|---|---|
| Lemma 66: a recorded weak certificate has votes from correct validators holding more than its threshold minus 20% | One certificate's execution |
| No two conflicting certificates with 60% thresholds are both recorded | One certificate's execution |
| No one-time key signs two hashes, and a budget within each kind's keys is never refused | The Ax signer for one slot |
| Lemma 48: at most four blocks of a slot are notarized-fallback, and a correct node casts at most three notar-fallback votes | One slot's votes |
| Theorem 3 (safety): finalized blocks lie on one chain | One execution across slots |
| WOTS-TS target sum: a signature's chain values sign only the signed positions | Position vectors |
| Lemma 71: all correct nodes set every slot's timeout and reach ParentReady for every window | The state once all messages have arrived |
| Lemmas 69 and 72: after GST, a strong certificate or ParentReady reaches all correct nodes within 2Δ | One leader window in time |
| Theorem 4: after GST, a correct leader's blocks are voted for and fast-finalized by all correct nodes | One leader window in time |

A hypothesis that can never be met makes any theorem true. To rule that out, each model comes with an example execution that meets all its hypotheses and includes a byzantine validator. The one-slot example is the paper's own Example 49, in which four blocks of a slot are all notarized-fallback, so Lemma 48's bound is reached. A joint example shows the three protocol models can hold of one execution together. That one model's hypotheses imply another's is not proved.

## 5. Linking the proofs to the code

The proofs do not mention the Rust code. Instead, the code is checked against the models' hypotheses in six ways.

1. **Randomized tests.** The votor is driven with random sequences of blocks, pool events, weak certificates and timeouts. Every vote it casts is checked against the hypotheses of the safety model, and its duties against those of the liveness model. On a paused clock it is checked against the timed model: timeouts fire at the paper's times. The pool is checked in a one-slot simulation with up to 2 of 11 validators byzantine, an equivocating leader and random message order.
2. **Exhaustive bounded checks.** The same rules are checked on `VotorCore` for *every* sequence of up to three events, rather than for samples: over two leader windows, two candidate blocks per slot, any parent for each block, every kind of event, and a signer that may refuse any vote (`src/consensus/votor/exhaustive.rs`). That is 1.4 billion runs for the safety rules and 176 million for the duties. Bounded model checking with Kani was tried first, but on Votor's heap-allocated state it ran out of memory on a single event.
3. **Mutation testing.** `just mutation-check` plants bugs in the pool and the votor, one at a time, and confirms the tests catch each one.
4. **Model and code side by side.** The Ax signer model and the Rust signer pick the same keys on a shared request sequence.
5. **A proved copy of the votor's core.** [`rattle/votor/`](../rattle/votor/README.md) copies `VotorCore` to Rattle, whose compiler proves the copy against its contracts. Each vote the copy asks for must be allowed by a ghost history of what it received and cast, and its handlers keep an invariant tying its state to that history. An AnTT theorem (`Bridge.run_of`) builds a `Run` from such histories, with the pool, the blockstore, the signer and windows of 4 slots as hypotheses, so Theorem 3 holds of executions whose correct nodes run the copy. The Rust `VotorCore` agrees with the copy on every sequence of two events, 1.5 million runs with signer refusals (`just rattle`). The copy is also proved never to panic. Proving it found one behaviour of both: on a notarization cert of slot 0, the votor finalized the genesis block. Under Assumption 1 that cert cannot form, but both now ignore it (D27).
6. **A panic-free copy of the Ax verifier.** [`rattle/ax/`](../rattle/ax/README.md) copies SHA-256, WOTS-TS verification and the Merkle path check to Rattle, put together as `AxSignature::verify_with_proof` does, and proves that it never panics on any input. With no specification of SHA-256 in AnTT, that it accepts what the Rust verifier accepts is tested, on the conformance vectors and on 2,380 valid and tampered signatures, paths and keys.

Local clusters also keep finalizing for 60 s with crashed nodes, and with 1 or 2 of 11 validators byzantine. Every finality proof a correct node gives verifies. Fuzzing of messages, shreds and finality proofs found no panic. Conformance vectors in [`vectors/`](../vectors/README.md) fix the byte formats of WOTS-TS, Ax, messages and relay keys, so another implementation can check itself against this one.

## 6. Evaluation

**Latency model.** The paper's evaluation simulates latency on Solana's mainnet stake distribution and ping data. Rattleglow extends the reference implementation's simulator to Quantumglow (`just sim-quantumglow`). On 941 mainnet validators, with both protocols run on the same 100 sampled slots, Quantumglow finalizes 3 to 9 ms later than Alpenglow. Waiting for the block commitment delays voting by at most 0.2 ms. The weak notarization certificate comes 1 to 7 ms later, and ParentReady 25 to 30 ms later: a round of approvals.

**Running clusters.** Four nodes of the `node` binary on one machine, one started 20 s late, exchange their Ax keys over the network and finalize through slot 147 in 60 s. The late node finalizes from slot 51.

**Real network.** No geo-distributed run has been made yet. [`testnet/`](../testnet/README.md) runs one with a single command on machines reachable over SSH. It runs Quantumglow and then upstream Alpenglow on the same machines, and compares their finalization latency from the nodes' logs.

## 7. Notes on the paper

Checking the proofs turned up six places where the paper's arguments need something they don't state, or read a definition differently from a proof that uses it. Each is written up as a question for the authors in [`paper-notes.md`](paper-notes.md). None is confirmed by the authors, and in each case the theorem holds under the reading taken here.

1. Lemma 39's proof needs every correct node to have voted in the slot, which it does not show.
2. Theorems 2 and 4 allow a block to arrive at the same instant its timeout fires.
3. Theorem 2's cases for SafeToNotar and SafeToSkip read Definition 16 differently from its text.
4. A leader's block commitment can break Lemma 22: a leader that skipped a slot can still commit a block in it.
5. Lemma 71's induction has no stated first window.
6. The genesis block needs exceptions to Definition 15 and Algorithm 2.

## 8. Limitations

- **The proofs are about models, not the Rust code.** The link to the code is tested on samples, and checked exhaustively only for sequences of up to three events. Rattle proves a copy of the votor's decision core against `Run`'s votor hypotheses, and the Rust core is tested against the copy on every sequence of two events. The pool, the blockstore and the rest of the node are not in Rattle.
- **The liveness of the Rust code is not claimed.** The pool's timing, Rotor's latency and the network's are not tested against the timed model.
- **Keys and epochs.** Ax roots come from a file rather than a chain, and there is one epoch: a cluster votes only in the slots its keys were made for. Nodes exchange keys when they start rather than before the epoch, so a cluster may skip its first slots.
- **Dissemination under attack.** Forged handshakes change no key, but a flood of them can delay pairs that have no key yet.
- **No real-network measurement**, and no audit. Constant-time signing and the networking layer are not claimed correct.

## 9. Reproducing

From a clone, with Rust and [`just`](https://github.com/casey/just):

| Command | What it does |
|---|---|
| `just proofs` | Checks every AnTT proof. The first run builds AnTT: about 20 minutes and 4 GB of memory |
| `just check` | Formatting, lints, docs, licenses, dependencies, fuzz build and the test suite |
| `just test-slow` | Adds the long tests: cluster liveness, adversarial clusters, many pool simulations, and the exhaustive checks of the votor on all sequences of three events |
| `just mutation-check` | Plants each known bug and checks a test catches it (over 30 minutes) |
| `just votor-logic` | Checks the votor's rules and the bridge to `Run` (`rattle/votor/logic`, `rattle/votor/bridge`) |
| `just rattle` | Builds the Rattle votor and Ax verifier, which checks their proofs, and tests the Rust code against them: the votor on every sequence of two events, the verifier on 2,380 cases. Needs a built Rattle compiler: hours, and about 30 GB of memory |
| `just sim-quantumglow` | The latency comparison (needs `./download_data.sh` first) |
| `testnet/local.sh` | A local cluster with latency measurement |

## Acknowledgements

The protocol is by Quentin Kniep, Jakub Sliwinski and Roger Wattenhofer. The code base is the Alpenglow reference implementation by Anza Technology, Inc. The proofs use Rattle and AnTT from Anthropic.
