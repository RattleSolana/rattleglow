# Rattleglow

Rattleglow is a research implementation of **Quantumglow**, the post-quantum variant of the Alpenglow consensus protocol, with machine-checked proofs of the protocol's safety and liveness arguments in AnTT, the proof assistant of [Rattle](https://github.com/anthropics/rattle).

> **Status: research prototype.** This is not audited and is not for production use. It is not an Anza or Solana project. [CLAIMS.md](CLAIMS.md) lists what is proved, what is tested, what is assumed, and what is not claimed. The machine-checked proofs are about models of the protocol, not about the Rust code.

## What is here

- **Quantumglow in Rust**, built on the Alpenglow reference implementation: hash-based one-time signatures instead of BLS, weak and strong certificates with approvals, block commitments instead of shred signatures, and relay keys agreed with ML-KEM-768.
- **Machine-checked proofs**, with no axioms, of the paper's safety theorem (Theorem 3), its liveness results (Lemma 71 and, after GST, Theorem 4), Lemma 48 and Lemma 66, the one-time-key budget and the WOTS-TS target-sum lemma, each in a model of the protocol ([`proofs/`](proofs/README.md)).
- **Tests linking the code to the models**: Votor's decisions checked against the proofs' hypotheses on random event sequences and on *every* sequence of up to three events, the pool in a randomized adversarial simulation, and planted bugs that the tests must catch.
- **Six questions on the paper's proofs**, places where checking them needed something the paper does not state ([`docs/paper-notes.md`](docs/paper-notes.md)).
- **Latency**: in the paper's latency model on Solana mainnet data, Quantumglow finalizes 3 to 9 ms later than Alpenglow. Scripts to measure both on real machines are in [`testnet/`](testnet/README.md).

Start with [docs/overview.md](docs/overview.md) for a short tour, or [docs/report.md](docs/report.md) for the full write-up. To check the proofs against the paper, see [docs/reviewing.md](docs/reviewing.md).

## Sources

- **Specification.** Section 5 of the Alpenglow white paper v1.2 (July 29, 2026), by Quentin Kniep, Jakub Sliwinski and Roger Wattenhofer (Anza). Anza summarizes it in [*Quantumglow: Will Solana's Performance Survive Quantum Computing?*](https://www.anza.xyz/blog/quantumglow-will-solana%E2%80%99s-performance-survive-quantum-computing).
- **Code base.** A fork of the research Alpenglow reference implementation, [qkniep/alpenglow](https://github.com/qkniep/alpenglow) (Apache-2.0, © Anza Technology, Inc.). It starts from upstream commit `6e8cf86104efc316e9e249cb17531d25e051859f`, on the branch that adds WOTS-TS one-time signatures and Ax. The upstream README is kept in [docs/ALPENGLOW_README.md](docs/ALPENGLOW_README.md).
- **Verification tools.** [Rattle and AnTT](https://github.com/anthropics/rattle), a research preview from Anthropic. Rattle is unaudited. AnTT checks the models of Phase 2. Rattle proves a copy of Votor's decision core, and that a copy of the Ax verifier never panics; the Rust code is tested against both (Phase 3 below).

## Implementation

- **Signatures.** Votes and approvals are signed with Ax, the hash-based scheme of Section 5.2: every validator has 14 one-time WOTS-TS keys per slot, one for each message it may sign. BLS aggregation is gone from consensus.
- **Certs.** Certs are recorded locally and never sent. A weak cert comes from Alpenglow's vote thresholds or from approvals by 20% of stake, a strong cert from approvals by 60%, and `ParentReady` needs strong certs (Definitions 59 to 64). The timeout is 4Δ (Definition 65).
- **Block commitments.** A leader signs one commitment per block and sends it through the 64 Rotor relays. Validators vote for a block only once its commitment arrived through 32 relay positions, and conflicting commitments make them skip the leader's window (Definition 53).
- **Key safety.** A node records every one-time key it uses in a write-ahead log on disk before it hands out the signature, so it never reuses a key, even across restarts.
- **Finality proofs.** Nodes can bundle the votes and approvals that finalize a block into a proof that anyone holding the validators' on-chain key roots can check (Section 5.7).

### Known limits

- Ax public keys are exchanged over the network and checked against roots, but the roots come from a file rather than a chain, and there is one epoch: a cluster votes only in the slots its keys were made for, 18,000 by default and 1024 for in-process test clusters (D5 in DECISIONS.md).
- Shreds are unsigned (Definitions 51 and 52) and every dissemination hop is authenticated with a pairwise key, agreed with ML-KEM-768 and X25519 together, so it stays secret if either holds, and taken only once the peer confirms it, so a quantum adversary cannot forge handshakes (D11, D12).
- Of the `simulations` binary, only the latency comparison (`just sim-quantumglow`) models Quantumglow; the rest models upstream Alpenglow.
- The crate, its binaries and its log target are still named `alpenglow`, as upstream: for example `RUST_LOG=alpenglow=debug`.

## Build and test

Tests need a recent stable Rust; formatting needs nightly `rustfmt`. Development tasks run through a [`Justfile`](Justfile), and `just` lists them.

```bash
cargo build --release
cargo test --all-features --lib    # unit tests; two need ./download_data.sh first
cargo test --release --all-features --test liveness --test adversarial -- --include-ignored --test-threads=1
just check                         # everything CI runs: lints, docs, licenses, all tests
just mutation-check                # plants bugs in the pool and the votor and checks the tests catch them
just votor-logic                   # checks the Rattle votor's rules and its bridge to the safety proof
just rattle                        # builds the Rattle votor and Ax verifier, checking their proofs, and tests the Rust code against them
./run.sh                           # a local cluster on localhost
```

## Project rules

- Never describe the project as "fully verified" or "production ready".
- Every public statement about the project comes from [CLAIMS.md](CLAIMS.md).
- Every place where the paper had to be interpreted is recorded in [DECISIONS.md](DECISIONS.md).

## Plan

1. **Complete Quantumglow in Rust** (done). This covers four pieces of the paper's Section 5:
   - Ax signatures in consensus.
   - Block commitments instead of per-shred signatures.
   - Approvals, with weak and strong cert pools.
   - The adapted timeouts and standstill procedure.
2. **Protocol proofs in AnTT** (done). Model Quantumglow and prove its safety (Theorem 3), its liveness, and the one-time-key budget.
3. **Rattle** (in progress). Votor's decision core is copied to Rattle and proved to meet the votor's hypotheses of the safety proof, and the Rust votor is tested against it on every sequence of two events ([rattle/votor](rattle/votor/README.md)). A Rattle copy of the Ax verifier is proved never to panic and tested against the Rust one ([rattle/ax](rattle/ax/README.md)). Still to do: the rest of the node.

## License

Apache-2.0, as for the upstream code. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Copyright of the upstream code remains with Anza Technology, Inc.
