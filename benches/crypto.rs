// Copyright (c) Anza Technology, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Benchmarks of hashing, Merkle trees, Ed25519 and WOTS-TS.

use alpenglow::crypto::merkle::{SliceMerkleTree, SliceProof};
use alpenglow::crypto::{Signature, hash, signature, wots};
use alpenglow::shredder::{MAX_DATA_PER_SHRED, MAX_DATA_PER_SLICE};
use divan::counter::{BytesCount, ItemsCount};
use rand::prelude::*;

fn main() {
    // run registered benchmarks.
    divan::main();
}

#[divan::bench(name = "hash", consts = [16, 32, MAX_DATA_PER_SHRED, MAX_DATA_PER_SLICE])]
fn hash_bytes<const N: usize>(bencher: divan::Bencher) {
    bencher
        .counter(BytesCount::new(N))
        .with_inputs(|| (0..N).map(|_| rand::random::<u8>()).collect())
        .bench_values(|s: Vec<u8>| hash(&s));
}

#[divan::bench(consts = [64, 512, 1024])]
fn merkle_tree<const N: usize>(bencher: divan::Bencher) {
    bencher
        .counter(ItemsCount::new(1_usize))
        .with_inputs(|| {
            let mut rng = rand::rng();
            let mut leaves = vec![Vec::new(); N];
            for leaf in &mut leaves {
                rng.fill_bytes(leaf);
            }
            leaves
        })
        .bench_values(|leaves: Vec<Vec<u8>>| {
            let _ = SliceMerkleTree::new(&leaves);
        });
}

#[divan::bench(consts = [64, 512, 1024])]
fn merkle_proof<const N: usize>(bencher: divan::Bencher) {
    bencher
        .counter(ItemsCount::new(1_usize))
        .with_inputs(|| {
            let mut rng = rand::rng();
            let mut leaves = vec![Vec::new(); N];
            for leaf in &mut leaves {
                rng.fill_bytes(leaf);
            }
            SliceMerkleTree::new(&leaves)
        })
        .bench_values(|tree: SliceMerkleTree| tree.create_proof(0));
}

#[divan::bench(consts = [64, 512, 1024])]
fn merkle_verify<const N: usize>(bencher: divan::Bencher) {
    bencher
        .counter(ItemsCount::new(1_usize))
        .with_inputs(|| {
            let mut rng = rand::rng();
            let mut leaves = vec![Vec::new(); N];
            for leaf in &mut leaves {
                rng.fill_bytes(leaf);
            }
            let tree = SliceMerkleTree::new(&leaves);
            let proof = tree.create_proof(0);
            (tree, leaves[0].clone(), 0, proof)
        })
        .bench_values(
            |(tree, data, index, proof): (SliceMerkleTree, Vec<u8>, usize, SliceProof)| {
                SliceMerkleTree::check_proof(&data, index, &tree.get_root(), &proof)
            },
        );
}

#[divan::bench]
fn sign_ed25519(bencher: divan::Bencher) {
    bencher
        .counter(ItemsCount::new(1_usize))
        .with_inputs(|| {
            let mut rng = rand::rng();
            let mut bytes = [0; 128];
            rng.fill_bytes(&mut bytes);
            let sk = signature::SecretKey::new(&mut rng);
            (sk, bytes)
        })
        .bench_values(|(sk, bytes): (signature::SecretKey, [u8; 128])| {
            let _ = sk.sign_bytes(&bytes);
        });
}

#[divan::bench]
fn verify_ed25519(bencher: divan::Bencher) {
    bencher
        .counter(ItemsCount::new(1_usize))
        .with_inputs(|| {
            let mut rng = rand::rng();
            let mut bytes = [0; 128];
            rng.fill_bytes(&mut bytes);
            let sk = signature::SecretKey::new(&mut rng);
            (sk.sign_bytes(&bytes), bytes, sk.to_pk())
        })
        .bench_values(
            |(sig, bytes, pk): (Signature, [u8; 128], signature::PublicKey)| {
                sig.verify_bytes(&bytes, &pk)
            },
        );
}

/// Arbitrary seed, key identifier and message for the WOTS-TS benchmarks.
fn wots_inputs() -> (wots::Seed, wots::KeyId, [u8; 32]) {
    let mut rng = rand::rng();
    let (mut seed, mut key, mut message) = ([0; 32], [0; wots::KEY_ID_BYTES], [0; 32]);
    rng.fill_bytes(&mut seed);
    rng.fill_bytes(&mut key);
    rng.fill_bytes(&mut message);
    (wots::Seed(seed), wots::KeyId(key), message)
}

#[divan::bench]
fn keygen_wots(bencher: divan::Bencher) {
    bencher
        .with_inputs(wots_inputs)
        .bench_values(|(seed, key, _)| wots::public_key(&seed, key));
}

#[divan::bench]
fn sign_wots(bencher: divan::Bencher) {
    bencher
        .with_inputs(wots_inputs)
        .bench_values(|(seed, key, message)| wots::sign(&seed, key, &message));
}

#[divan::bench]
fn verify_wots(bencher: divan::Bencher) {
    bencher
        .with_inputs(|| {
            let (seed, key, message) = wots_inputs();
            let public_key = wots::public_key(&seed, key);
            let signature = wots::sign(&seed, key, &message);
            (public_key, key, message, signature)
        })
        .bench_values(|(public_key, key, message, signature)| {
            wots::verify(&public_key, key, &message, &signature)
        });
}
