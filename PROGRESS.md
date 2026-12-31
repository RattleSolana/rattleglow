# Progress

## Starting point

- Forked `qkniep/alpenglow` at commit `6e8cf86`, which had WOTS-TS and Ax signatures but did not use them in consensus. Everything since is tracked under the phases below.

## Phase 1: Quantumglow in Rust

- [x] Ax signatures for all votes and approvals, replacing BLS and aggregation (keys exchanged over the network against committed roots, see D5)
- [x] Rotor block commitments sent through the relays, Block event only after γ commitments, conflicting commitments trigger TrySkipWindow (Def 53; D10)
- [x] Rotor: drop the shred signatures (Defs 51-52), with relay authentication (D11, D12)
- [x] Post-quantum relay keys: ML-KEM-768 handshakes, hybrid with X25519 (Section 5.7; D11)
- [x] Pool: weak and strong certs and approvals (Defs 59-64), with ParentReady coming from strong certs
- [x] Δtimeout set per Def 65 (4Δ)
- [x] Standstill rebroadcasts the node's own votes and approvals
- [x] Used-key state is persisted before any signature is sent (`node` binary; D9)
- [x] External finality proof and a standalone verifier (Section 5.7): `Pool::finality_proof` builds it, `FinalityProof::verify` checks it against on-chain roots only
- [x] Tests: the existing suite, adversarial suites that check lemma-level invariants, and a latency simulation
  - [x] Existing suite ported: all unit tests pass, except 2 unit tests and 1 doctest that need the ping dataset (`./download_data.sh`), as upstream; all liveness tests pass
  - [x] Pool-level adversarial simulation (`pool::adversarial_tests`): byzantine votes and approvals, equivocating leader, random delivery order; checks Lemmas 26, 30, 31, 66, 68, 69 (untimed), 73 and Definitions 16 and 63; `just mutation-check` confirms it catches planted threshold bugs
  - [x] Network-level adversarial tests (`tests/adversarial.rs`): 1 and 2 byzantine validators equivocating as leaders and sending conflicting, impersonating, out-of-range and malformed messages to a running cluster; found and fixed unbounded replay and storage of block commitments (D15)
  - [x] Fuzz targets for the new message types (`deserialize_disseminator_message`, `finality_proof_verify`)
  - [x] Latency simulation (`just sim-quantumglow`): Quantumglow against Alpenglow in one model, on the same sampled slots
- [x] Ax keys exchanged over the network: the `node` binary derives its own keys, checks them against its root and fetches the rest through repair, slot by slot, with Merkle paths (D5)
- [x] Conformance vectors for WOTS-TS, Ax, consensus messages and relay keys ([`vectors/`](vectors/README.md))
- [x] Testnet scripts: one command runs a cluster on machines over SSH and measures finalization latency ([`testnet/`](testnet/README.md))
- [ ] A geo-distributed testnet run (needs rented machines)
- [ ] On-chain commitment of Ax roots and epoch changes (D5)

## Phase 2: AnTT

- [x] Model of Votor and the Pool
  - [x] Validators, stake and Assumption 1; an execution of one cert, with Definitions 61 and 62 as hypotheses (`proofs/`)
  - [x] Votor's rules across slots, as hypotheses of one execution (`Run` in `proofs/src/Safety.antt`)
- [x] Lemma 66, for weak certs, and strong certs implying weak ones
- [x] Theorem 3 (`safety` in `proofs/src/Safety.antt`)
  - [x] The step from Lemmas 24 and 26: no two conflicting weak certs (`no_conflicting_weak_certs`)
  - [x] Lemmas 22 to 33 and Theorem 1 of Alpenglow over weak certs, with strong certs giving weak ones for ParentReady
- [x] Key-budget theorem, for a model of the signer: no key signs twice, and a budget within each kind's keys is never refused (`proofs/src/Keys.antt`)
  - [x] Lemma 48 and the steps of Lemmas 46 and 47 it uses, which bound the notar-fallback blocks of a correct validator, in a model of one slot (`proofs/src/Fallback.antt`)
  - [x] Joined to the signer model: a correct validator's notar-fallback requests are never refused (`fallback_votes_never_refused`, `fallback_approvals_never_refused`)
- [x] WOTS-TS non-domination lemma (`proofs/src/Wots.antt`)
- [x] Liveness (Section 5.6)
  - [x] Without timing: Lemmas 36 to 40, 68, 70 and 71 in a model of what an execution eventually reaches (`proofs/src/Liveness.antt`)
  - [x] With timing: Lemmas 69 and 72, and Theorem 4 (`proofs/src/Timing.antt`)
- [x] Independent review of every model's hypotheses against the paper, with findings fixed or recorded (D24 to D26), and an example per model with a byzantine validator
- [x] One execution that meets the safety, untimed and timed liveness models together (`proofs/src/JointExample.antt`)
- [x] Notes on the paper's proofs, as questions for the authors ([`docs/paper-notes.md`](docs/paper-notes.md))
  - [x] Test the Rust votor against `Live`'s rules (`consensus::votor::tests`)
  - [x] Test the Rust pool against `Live`'s rules (`pool::adversarial_tests`, one slot)
  - [x] Votor's decisions split into a pure core (`VotorCore`), checked against `Run`'s and `Live`'s rules on every sequence of up to three events (`consensus::votor::exhaustive`)
- [x] Technical report ([`docs/report.md`](docs/report.md))

## Phase 3: Rattle

- [x] The Rattle compiler, built at the pinned commit (`3237c14`) on a 6-core machine with 31 GB of memory and added swap
- [x] Votor's decision core in Rattle ([`rattle/votor/`](rattle/votor/README.md)): a copy of `VotorCore` whose `cast` must be allowed by its history and whose handlers keep an invariant tying its state to that history, and which never panics (`bazel build //:votor`, no axioms)
  - [x] The votor's rules for one history, in AnTT (`rattle/votor/logic`): Lemmas 22 and 24, Algorithm 2's lines 11 and 19, Definitions 15 and 16, for one votor
  - [x] The bridge to `Run`: an execution whose correct nodes run the Rattle votor is a `Run`, so Theorem 3 holds of it (`Bridge.run_of`, `Bridge.votor_safety`); the pool, blockstore, signer and deployment stay hypotheses
- [x] Differential tests against the Rust code: the Rattle votor and `VotorCore` agree on every sequence of two events, signer refusals included (`just rattle`)
- [x] Ax verifier in Rattle (optional in [docs/phase3.md](docs/phase3.md)): a copy of SHA-256, WOTS-TS verification and the Merkle path check, proved never to panic, and agreeing with the Rust verifier on 2,380 cases ([`rattle/ax/`](rattle/ax/README.md))
- [ ] The rest of the node in Rattle: the async shell around the votor, the pool, the blockstore

## Blockers

- None for Phase 3 as planned. A Rattle build needs a machine with about 30 GB of memory; `just rattle` documents the setup.
