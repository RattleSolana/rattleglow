# The Ax verifier in Rattle

A Rattle copy of `AxSignature::verify_with_proof` in [`src/crypto/ax.rs`](../../src/crypto/ax.rs). This is the optional second step of [`docs/phase3.md`](../../docs/phase3.md).

## Layout

- `src/lib.rt` is the verifier. It has four parts:
  - SHA-256: the compression function, and a streaming hasher.
  - WOTS-TS verification (`wots::verify` in `src/crypto/wots.rs`).
  - The Merkle path check (`MerkleTree::check_proof` in `src/crypto/merkle.rs`).
  - `verify_with_proof`, which puts them together as the Rust code does:
    1. the key index must be in the message's range;
    2. the signer must have a root, and the slot must be in the epoch;
    3. the slot's 14 public keys must hash to a leaf under that root;
    4. the signature is then a WOTS-TS signature of the block hash, or the preimage of the key for the messages that sign no block.
- `proofs/Lib.antt` names the default tactic, which answers every goal. No proofs are written by hand.
- `replay/` reads verification cases from standard input and prints the answers. It is plain Rust built by Rattle, with `proved = False`.

## What is proved

The crate is `#![never_panics]`. No function of it panics on any input:
- no index is out of bounds;
- no arithmetic overflows;
- no shift is too wide;
- no cast loses bits.

Nothing is assumed beyond Rattle's and AnTT's trusted base: there are no axioms, holes or unanswered goals.

## What is tested

What the copy computes is tested, not proved, because AnTT has no specification of SHA-256 to prove it against. `crypto::ax::rattle_tests::rattle_ax_agrees` checks that it answers as the Rust code does on 2,380 cases:
- the WOTS-TS conformance vectors in [`vectors/`](../../vectors/README.md);
- fresh WOTS-TS signatures, Merkle paths in random trees, and Ax signatures of every message of every slot of an epoch;
- each of those tampered with: another signer, slot, message, key, root, index, or a flipped bit in the signature, a key or the path.

## How it differs from the Rust code

The answers are the same, but two parts are written differently:
- WOTS-TS chain positions are read straight from the digest's bits, at offset 5 × chain. The Rust code shifts them through a 64-bit buffer. Both read the digest's words from the least significant bit.
- `verify_with_proof` takes the epoch's roots as a list and the message as an enum. The Rust code takes its own types.

## Not claimed

- That the copy computes SHA-256, or that it accepts exactly the valid signatures. Both are only tested.
- Anything about the Rust verifier, which is only tested against the copy.
- The security of WOTS-TS itself. See `proofs/src/Wots.antt` for what is proved of it.

## Building

`just rattle` builds this crate and the votor, and runs both differential tests. It needs Rattle's compiler at the pinned commit: see [`rattle/votor/README.md`](../votor/README.md).
