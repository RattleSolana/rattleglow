// Copyright (c) Rattleglow contributors
// SPDX-License-Identifier: Apache-2.0

//! Differential test of the Rattle copy of the Ax verifier (`rattle/ax`) against this one.
//!
//! The Rattle copy is proved never to panic, but there is no specification of SHA-256 to
//! prove what it computes. This test checks that it answers as the Rust code does: on the
//! WOTS-TS conformance vectors, on fresh signatures, Merkle paths and Ax signatures, and on
//! each of them tampered with. The replay program's input format is described in
//! `rattle/ax/replay/src/main.rs`.

use std::io::Write as _;
use std::process::{Command, Stdio};

use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

use super::*;
use crate::crypto::merkle::PlainMerkleTree;
use crate::crypto::wots::Signature;

fn list(items: &[impl AsRef<[u8]>]) -> String {
    if items.is_empty() {
        return "-".into();
    }
    items.iter().map(hex::encode).collect::<Vec<_>>().join(",")
}

fn bytes(item: &[u8]) -> String {
    if item.is_empty() {
        "-".into()
    } else {
        hex::encode(item)
    }
}

/// One case for the replay program, and what the Rust code answers.
struct Case {
    line: String,
    expected: bool,
}

fn wots_case(pk: &HashValue, key: KeyId, message: &[u8; 32], signature: &[u8]) -> Case {
    let parsed: Signature = crate::network::deserialize(signature).expect("fixed-size signature");
    Case {
        line: format!(
            "wots {} {} {} {}",
            hex::encode(pk),
            hex::encode(key.0),
            hex::encode(message),
            hex::encode(signature)
        ),
        expected: wots::verify(pk, key, message, &parsed),
    }
}

fn flip(mut data: Vec<u8>, rng: &mut StdRng) -> Vec<u8> {
    let i = rng.random_range(0..data.len());
    data[i] ^= 1 << rng.random_range(0..8);
    data
}

/// The conformance vectors, and fresh signatures with each part tampered with.
fn wots_cases(rng: &mut StdRng) -> Vec<Case> {
    let mut cases = Vec::new();
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/quantumglow-v1.json");
    let vectors: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    for v in vectors["wots"].as_array().unwrap() {
        let field = |name: &str| hex::decode(v[name].as_str().unwrap()).unwrap();
        let pk: HashValue = field("public_key").try_into().unwrap();
        let key = KeyId(field("key_id").try_into().unwrap());
        let message: [u8; 32] = field("message").try_into().unwrap();
        let case = wots_case(&pk, key, &message, &field("signature"));
        assert!(case.expected, "a conformance vector verifies");
        cases.push(case);
    }
    for _ in 0..60 {
        let seed = Seed(rng.random());
        let key = KeyId(rng.random());
        let message: [u8; 32] = rng.random();
        let pk = wots::public_key(&seed, key);
        let signature = crate::serialize(&wots::sign(&seed, key, &message));
        cases.push(wots_case(&pk, key, &message, &signature));
        cases.push(wots_case(&pk, key, &message, &flip(signature.clone(), rng)));
        let other: [u8; 32] = rng.random();
        cases.push(wots_case(&pk, key, &other, &signature));
        let mut other_key = key;
        other_key.0[rng.random_range(0..KEY_ID_BYTES)] ^= 1;
        cases.push(wots_case(&pk, other_key, &message, &signature));
        let other_pk: HashValue = flip(pk.to_vec(), rng).try_into().unwrap();
        cases.push(wots_case(&other_pk, key, &message, &signature));
    }
    cases
}

fn merkle_case(leaf: &[u8], index: usize, root: &Hash, proof: &[Hash]) -> Case {
    let proof = proof.to_vec();
    Case {
        line: format!(
            "merkle {} {index} {} {}",
            bytes(leaf),
            hex::encode(root),
            list(&proof)
        ),
        expected: PlainMerkleTree::check_proof(&leaf.to_vec(), index, root, &proof),
    }
}

/// Paths in random trees, and paths with the index, an element, the root or the length off.
fn merkle_cases(rng: &mut StdRng) -> Vec<Case> {
    let mut cases = Vec::new();
    for _ in 0..40 {
        let n = rng.random_range(1..40);
        let leaves: Vec<Vec<u8>> = (0..n)
            .map(|_| (0..rng.random_range(0..80)).map(|_| rng.random()).collect())
            .collect();
        let tree = PlainMerkleTree::new(&leaves);
        let root = tree.get_root();
        for _ in 0..4 {
            let i = rng.random_range(0..n);
            let proof = tree.create_proof(i);
            cases.push(merkle_case(&leaves[i], i, &root, &proof));
            cases.push(merkle_case(&leaves[i], i ^ 1, &root, &proof));
            cases.push(merkle_case(&leaves[(i + 1) % n], i, &root, &proof));
            if !proof.is_empty() {
                let mut tampered = proof.clone();
                let k = rng.random_range(0..tampered.len());
                tampered[k] = Hash(flip(tampered[k].0.to_vec(), rng).try_into().unwrap());
                cases.push(merkle_case(&leaves[i], i, &root, &tampered));
                cases.push(merkle_case(&leaves[i], i, &root, &proof[..proof.len() - 1]));
            }
            let mut longer = proof.clone();
            longer.push(Hash(rng.random()));
            cases.push(merkle_case(&leaves[i], i, &root, &longer));
            let other_root = Hash(flip(root.0.to_vec(), rng).try_into().unwrap());
            cases.push(merkle_case(&leaves[i], i, &other_root, &proof));
        }
    }
    // a path longer than any tree allows is refused, even if it leads to the root
    let leaf = b"leaf".to_vec();
    let path: Vec<Hash> = (0..=MAX_PATH).map(|_| Hash(rng.random())).collect();
    let root = PlainMerkleTree::derive_root(&leaf, 0, &path);
    cases.push(merkle_case(&leaf, 0, &root, &path));
    cases
}

/// Longest Merkle path `MerkleTree::check_proof` accepts.
const MAX_PATH: usize = crate::crypto::merkle::MAX_MERKLE_TREE_HEIGHT;

fn kind(message: &AxMessage) -> u8 {
    match message {
        AxMessage::NotarVote(_) => 0,
        AxMessage::NotarFallbackVote(_) => 1,
        AxMessage::NotarApproval(_) => 2,
        AxMessage::NotarFallbackApproval(_) => 3,
        AxMessage::SkipVote => 4,
        AxMessage::SkipFallbackVote => 5,
        AxMessage::SkipApproval => 6,
        AxMessage::FinalVote => 7,
        AxMessage::FinalApproval => 8,
    }
}

fn body(body: &AxSignatureBody) -> String {
    match body {
        AxSignatureBody::Block(signature) => {
            format!(
                "block:{}",
                hex::encode(crate::serialize(signature.as_ref()))
            )
        }
        AxSignatureBody::Preimage(preimage) => format!("preimage:{}", hex::encode(preimage)),
    }
}

fn ax_case(
    roots: &AxEpochRoots,
    proof: &SlotKeysProof,
    signer: ValidatorIndex,
    slot: Slot,
    message: AxMessage,
    signature: &AxSignature,
) -> Case {
    let hash = message.block_hash().map_or_else(|| "-".into(), hex::encode);
    Case {
        line: format!(
            "ax {} {} {} {} {} {} {} {} {} {hash} {} {}",
            hex::encode(roots.cluster.0),
            roots.first_slot.inner(),
            roots.num_slots,
            list(&roots.roots),
            hex::encode(proof.slot_keys.as_flattened()),
            list(&proof.path),
            signer.inner(),
            slot.inner(),
            kind(&message),
            signature.key_index,
            body(&signature.body),
        ),
        expected: signature
            .verify_with_proof(roots, proof, signer, slot, message)
            .is_ok(),
    }
}

/// Every message of every slot of an epoch, and each with the signer, slot, message, key,
/// signature or proof off.
fn ax_cases(rng: &mut StdRng) -> Vec<Case> {
    let cluster = AxClusterTag::new(&rng.random());
    let first_slot = Slot::new(rng.random_range(0..1000));
    let num_slots = 4;
    let seeds: Vec<[u8; 32]> = (0..3).map(|_| rng.random()).collect();
    let signer_of = |v: usize| AxSigner::new(seeds[v], cluster, ValidatorIndex::new(v as u64));
    let signers: Vec<_> = (0..3).map(signer_of).collect();
    let public_keys: Vec<_> = signers
        .iter()
        .map(|signer| Arc::new(signer.epoch_public_keys(first_slot, num_slots)))
        .collect();
    let roots = public_keys.iter().map(|keys| keys.root()).collect();
    let roots = Arc::new(AxEpochRoots::new(cluster, first_slot, num_slots, roots));
    let keys = AxEpochKeys::new(Arc::clone(&roots));
    for (v, public_keys) in public_keys.into_iter().enumerate() {
        keys.insert(ValidatorIndex::new(v as u64), public_keys)
            .unwrap();
    }
    let mut cases = Vec::new();
    for index in 0..signers.len() {
        let v = ValidatorIndex::new(index as u64);
        for s in 0..num_slots {
            let slot = Slot::new(first_slot.inner() + s);
            let proof = keys.slot_keys_proof(v, slot).unwrap();
            let hash: [u8; 32] = rng.random();
            let messages = [
                AxMessage::NotarVote(hash),
                AxMessage::NotarFallbackVote(hash),
                AxMessage::NotarApproval(hash),
                AxMessage::NotarFallbackApproval(hash),
                AxMessage::SkipVote,
                AxMessage::SkipFallbackVote,
                AxMessage::SkipApproval,
                AxMessage::FinalVote,
                AxMessage::FinalApproval,
            ];
            for message in messages {
                // A fresh signer with the same keys: one signer refuses to sign both a
                // notarization and a skip vote in a slot.
                let signature = signer_of(index).sign(slot, message).unwrap();
                let case = ax_case(&roots, &proof, v, slot, message, &signature);
                assert!(case.expected, "a fresh signature verifies");
                cases.push(case);
                // another signer, slot or message
                let other = ValidatorIndex::new((v.inner() + 1) % 4);
                cases.push(ax_case(&roots, &proof, other, slot, message, &signature));
                let next = Slot::new(slot.inner() + rng.random_range(1..6));
                cases.push(ax_case(&roots, &proof, v, next, message, &signature));
                let other_message = messages[rng.random_range(0..messages.len())];
                cases.push(ax_case(&roots, &proof, v, slot, other_message, &signature));
                let other_hash = AxMessage::NotarVote(rng.random());
                cases.push(ax_case(&roots, &proof, v, slot, other_hash, &signature));
                // another key, or a tampered signature
                let mut other_key = signature.clone();
                other_key.key_index = rng.random_range(0..16);
                cases.push(ax_case(&roots, &proof, v, slot, message, &other_key));
                let mut tampered = signature.clone();
                tampered.body = match &signature.body {
                    AxSignatureBody::Block(sig) => {
                        let flipped = flip(crate::serialize(sig.as_ref()), rng);
                        AxSignatureBody::Block(Box::new(
                            crate::network::deserialize(&flipped).unwrap(),
                        ))
                    }
                    AxSignatureBody::Preimage(preimage) => {
                        AxSignatureBody::Preimage(flip(preimage.to_vec(), rng).try_into().unwrap())
                    }
                };
                cases.push(ax_case(&roots, &proof, v, slot, message, &tampered));
                // a tampered proof: a key of the slot, or an element of the path
                let mut bad_keys = proof.clone();
                let k = rng.random_range(0..KEYS_PER_SLOT);
                bad_keys.slot_keys[k] = flip(bad_keys.slot_keys[k].to_vec(), rng)
                    .try_into()
                    .unwrap();
                cases.push(ax_case(&roots, &bad_keys, v, slot, message, &signature));
                let mut bad_path = proof.clone();
                let k = rng.random_range(0..bad_path.path.len());
                bad_path.path[k] = Hash(flip(bad_path.path[k].0.to_vec(), rng).try_into().unwrap());
                cases.push(ax_case(&roots, &bad_path, v, slot, message, &signature));
            }
        }
    }
    cases
}

#[test]
#[ignore = "needs the Rattle Ax verifier: set RATTLE_AX to its replay program"]
fn rattle_ax_agrees() {
    let program = std::env::var("RATTLE_AX").expect("RATTLE_AX names the program");
    let mut rng = StdRng::seed_from_u64(0x00a7_7e57);
    let mut cases = wots_cases(&mut rng);
    cases.extend(merkle_cases(&mut rng));
    cases.extend(ax_cases(&mut rng));
    let input: String = cases.iter().map(|c| format!("{}\n", c.line)).collect();
    let mut child = Command::new(&program)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("the program starts");
    let mut stdin = child.stdin.take().expect("piped stdin");
    let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let output = child.wait_with_output().expect("the program ends");
    writer.join().unwrap().unwrap();
    assert!(output.status.success(), "the program failed");
    let answers: Vec<&str> = std::str::from_utf8(&output.stdout)
        .unwrap()
        .lines()
        .collect();
    assert_eq!(answers.len(), cases.len(), "one answer per case");
    let mut accepted = 0;
    for (case, answer) in cases.iter().zip(&answers) {
        let expected = if case.expected { "true" } else { "false" };
        assert_eq!(*answer, expected, "on: {}", case.line);
        accepted += usize::from(case.expected);
    }
    println!("{} cases, {accepted} valid", cases.len());
}
