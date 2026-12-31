// Copyright (c) Anza Technology, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Ax ("Alpenglow XMSS"), the hash-based signature scheme of Quantumglow.
//!
//! Ax integrates one-time signatures (see [`super::wots`]) with the consensus protocol:
//! - Every validator has [`KEYS_PER_SLOT`] one-time keys for each slot of an epoch,
//!   one for every message a correct validator may sign in that slot.
//!   Which key signs a message follows from the message, see [`AxMessage`].
//!   Never signing two messages with one key thus comes down to never equivocating.
//! - Messages that carry nothing but their type and slot are signed by revealing
//!   the preimage of a commitment, which takes 24 bytes instead of a full signature.
//! - Validators hold the one-time public keys of all validators for the epoch,
//!   see [`AxEpochKeys`], so signatures carry no Merkle path to a long-term public key.
//! - All keys are bound to their cluster, see [`AxClusterTag`],
//!   so nothing signed or attacked in one cluster carries over to another.
//!
//! Before an epoch, every validator derives its public keys for that epoch, commits to
//! their root on chain, and sends them to all validators, who check them against the root.
//! These steps are [`AxSigner::epoch_public_keys`], [`AxEpochRoots`] and
//! [`AxEpochKeys::insert`].
//!
//! # Caveats
//!
//! Committing to roots on chain and sending public keys over the network are not
//! implemented. It is up to the caller to pass both from one validator to the others.
//! So is telling clusters apart, as nothing else here identifies a cluster yet.
//!
//! [`AxSigner::new`] keeps track of used keys in memory only. A validator that restarts
//! forgets what it signed, and could then sign a second message with a used key.
//! [`AxSigner::with_used_key_log`] keeps them in a write-ahead log on disk instead,
//! see [`used_keys`].
//!
//! # Differences from the white paper
//!
//! - There are 14 keys per slot rather than the 13 of the paper's key table: final
//!   approvals, which the paper's text describes, get a key of their own.
//! - The Merkle tree over a validator's public keys has one leaf per slot, holding all
//!   keys of the slot, rather than a subtree per slot. A proof of one key against the
//!   root, see [`SlotKeysProof`], thus carries all keys of its slot.

#[cfg(test)]
mod rattle_tests;
pub mod used_keys;

use std::mem::MaybeUninit;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use parking_lot::Mutex;
use thiserror::Error;
use wincode::config::Config;
use wincode::{SchemaRead, SchemaWrite};

use self::used_keys::{UsedKeyLog, UsedKeyLogError, UsedKeys};
use super::Hash;
use super::merkle::MerkleTree;
use super::wots::{self, HashValue, KEY_ID_BYTES, KeyId, Seed};
use crate::{Slot, ValidatorIndex};

/// Number of one-time keys every validator has per slot.
pub const KEYS_PER_SLOT: usize = 14;

/// The messages of a slot that validators sign with Ax.
///
/// Every kind of message has as many one-time keys per slot
/// as a correct validator sends different messages of that kind in one slot.
/// Messages about a block hold the hash of that block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AxMessage {
    /// The notarization vote, which also is the block commitment of the leader.
    NotarVote([u8; 32]),
    /// One of up to three notar-fallback votes.
    NotarFallbackVote([u8; 32]),
    /// The notarization approval.
    NotarApproval([u8; 32]),
    /// One of up to four notar-fallback approvals.
    NotarFallbackApproval([u8; 32]),
    /// The skip vote.
    SkipVote,
    /// The skip-fallback vote.
    SkipFallbackVote,
    /// The skip approval.
    SkipApproval,
    /// The finalization vote.
    FinalVote,
    /// The finalization approval, sent after finalizing a block of the slot.
    ///
    /// Consensus does not depend on it, it only serves proofs of finality.
    FinalApproval,
}

impl AxMessage {
    /// Returns the indices of the slot's keys that may sign this kind of message.
    const fn key_indices(&self) -> std::ops::Range<u8> {
        match self {
            Self::NotarVote(_) => 0..1,
            Self::NotarFallbackVote(_) => 1..4,
            Self::NotarApproval(_) => 4..5,
            Self::NotarFallbackApproval(_) => 5..9,
            Self::SkipVote => 9..10,
            Self::SkipFallbackVote => 10..11,
            Self::SkipApproval => 11..12,
            Self::FinalVote => 12..13,
            Self::FinalApproval => 13..14,
        }
    }

    /// Returns the hash of the block this message is about, if it is about one.
    ///
    /// Such messages are signed with a full one-time signature of the block hash.
    /// All others are fully determined by their key, and signed by revealing a preimage.
    const fn block_hash(&self) -> Option<&[u8; 32]> {
        match self {
            Self::NotarVote(block_hash)
            | Self::NotarFallbackVote(block_hash)
            | Self::NotarApproval(block_hash)
            | Self::NotarFallbackApproval(block_hash) => Some(block_hash),
            Self::SkipVote
            | Self::SkipFallbackVote
            | Self::SkipApproval
            | Self::FinalVote
            | Self::FinalApproval => None,
        }
    }
}

/// Number of keys per slot that sign a block hash, the first ones of the slot.
const BLOCK_KEYS_PER_SLOT: u8 = 9;
const _: () = {
    let last_block_message = AxMessage::NotarFallbackApproval([0; 32]);
    assert!(last_block_message.key_indices().end == BLOCK_KEYS_PER_SLOT);
    assert!(AxMessage::FinalApproval.key_indices().end as usize == KEYS_PER_SLOT);
};

/// Number of bytes of an [`AxClusterTag`].
const CLUSTER_TAG_BYTES: usize = 11;
// the tag is what validator, slot and key index leave of a key identifier
const _: () = assert!(CLUSTER_TAG_BYTES + 8 + 8 + 1 == KEY_ID_BYTES);

/// Tells the one-time keys of one cluster apart from those of all other clusters.
///
/// It is part of the identifier of every key, and thereby of everything that is hashed.
/// A validator with the same seed in two clusters thus has unrelated keys in the two,
/// and signing in both never makes one key sign two messages.
/// Nor does work spent attacking the keys of one cluster carry over to another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AxClusterTag([u8; CLUSTER_TAG_BYTES]);

impl AxClusterTag {
    /// Creates the tag of the cluster with the given identifier.
    ///
    /// The tag is the first 11 bytes of the identifier. So the identifier has to be
    /// a hash, such as that of the cluster's genesis block, for clusters to differ there.
    #[must_use]
    pub const fn new(cluster_id: &[u8; 32]) -> Self {
        let tag = cluster_id.first_chunk();
        Self(*tag.expect("identifier is longer than the tag"))
    }
}

/// Identifies one of a validator's one-time keys among all keys of all validators
/// of all clusters.
///
/// It holds validator, slot and key index in full, so no two keys of a cluster share
/// an identifier.
fn key_id(cluster: AxClusterTag, validator: ValidatorIndex, slot: Slot, key_index: u8) -> KeyId {
    let mut id = [0; KEY_ID_BYTES];
    let (tag, rest) = id.split_at_mut(CLUSTER_TAG_BYTES);
    tag.copy_from_slice(&cluster.0);
    rest[..8].copy_from_slice(&validator.inner().to_le_bytes());
    rest[8..16].copy_from_slice(&slot.inner().to_le_bytes());
    rest[16] = key_index;
    KeyId(id)
}

/// Derives the public key of one of a validator's one-time keys.
fn public_key(
    seed: &Seed,
    cluster: AxClusterTag,
    validator: ValidatorIndex,
    slot: Slot,
    key_index: u8,
) -> HashValue {
    let key = key_id(cluster, validator, slot, key_index);
    if key_index < BLOCK_KEYS_PER_SLOT {
        wots::public_key(seed, key)
    } else {
        wots::commitment(key, &wots::preimage(seed, key))
    }
}

/// An Ax signature of a vote or approval.
///
/// The signed message is not part of the signature. It consists of the signer, the slot,
/// the kind of message, and for messages about a block, the block hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AxSignature {
    /// Which of the signer's keys of the slot signed.
    key_index: u8,
    body: AxSignatureBody,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum AxSignatureBody {
    /// One-time signature of a block hash.
    Block(Box<wots::Signature>),
    /// Preimage of the public key, for messages that are determined by their key.
    Preimage(HashValue),
}

// NOTE: Serialized as the key index followed by the body, without a tag for the kind
// of body, as that follows from the key index.

// SAFETY: `TYPE_META` is the default `Dynamic`, which carries no obligation.
// `size_of` returns exactly the bytes `write` produces:
// one for the key index, then either the one-time signature or the preimage.
unsafe impl<C: Config> SchemaWrite<C> for AxSignature {
    type Src = Self;

    fn size_of(src: &Self::Src) -> wincode::WriteResult<usize> {
        let body = match &src.body {
            AxSignatureBody::Block(signature) => {
                <wots::Signature as SchemaWrite<C>>::size_of(signature)?
            }
            AxSignatureBody::Preimage(preimage) => preimage.len(),
        };
        Ok(body.saturating_add(1))
    }

    fn write(mut writer: impl wincode::io::Writer, src: &Self::Src) -> wincode::WriteResult<()> {
        writer.write(&[src.key_index])?;
        match &src.body {
            AxSignatureBody::Block(signature) => {
                <wots::Signature as SchemaWrite<C>>::write(writer, signature)
            }
            AxSignatureBody::Preimage(preimage) => Ok(writer.write(preimage)?),
        }
    }
}

// SAFETY: `TYPE_META` is the default `Dynamic`, which carries no obligation.
// `read` writes `dst` only via the single `dst.write(...)` on its `Ok` path;
// every `?` and the early return give `Err` before `dst` is touched.
unsafe impl<'de, C: Config> SchemaRead<'de, C> for AxSignature {
    type Dst = Self;

    fn read(
        mut reader: impl wincode::io::Reader<'de>,
        dst: &mut MaybeUninit<Self::Dst>,
    ) -> wincode::ReadResult<()> {
        let key_index = reader.take_byte()?;
        let body = if key_index < BLOCK_KEYS_PER_SLOT {
            let signature = <wots::Signature as SchemaRead<'de, C>>::get(&mut reader)?;
            AxSignatureBody::Block(Box::new(signature))
        } else if usize::from(key_index) < KEYS_PER_SLOT {
            AxSignatureBody::Preimage(reader.take_array()?)
        } else {
            return Err(wincode::ReadError::Custom("Ax key index out of range"));
        };
        dst.write(Self { key_index, body });
        Ok(())
    }
}

/// Different errors returned from [`AxSignature::verify`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum AxSignatureError {
    /// The public keys of the signer for the slot are not known.
    #[error("public keys of the signer for the slot are not known")]
    UnknownPublicKeys,
    /// The signature is not the signer's signature of the message for the slot.
    #[error("invalid signature on the message")]
    InvalidSignature,
}

impl AxSignature {
    /// Verifies that this is the signer's signature of the message for the slot.
    ///
    /// # Errors
    ///
    /// - [`AxSignatureError::UnknownPublicKeys`] if `keys` does not hold the signer's
    ///   public keys for `slot`, be it that they were not received, that the signer is
    ///   not a validator of the epoch, or that `slot` is not in the epoch of `keys`.
    /// - [`AxSignatureError::InvalidSignature`] if the signature is not valid.
    pub fn verify(
        &self,
        keys: &AxEpochKeys,
        signer: ValidatorIndex,
        slot: Slot,
        message: AxMessage,
    ) -> Result<(), AxSignatureError> {
        if !message.key_indices().contains(&self.key_index) {
            return Err(AxSignatureError::InvalidSignature);
        }
        let public_key = keys
            .public_key(signer, slot, self.key_index)
            .ok_or(AxSignatureError::UnknownPublicKeys)?;
        self.verify_with_public_key(keys.roots.cluster, public_key, signer, slot, message)
    }

    /// Verifies that this is the signer's signature of the message for the slot, checking
    /// the signer's public keys for the slot against its root in `roots`.
    ///
    /// Unlike [`Self::verify`], this needs none of the public keys validators send each
    /// other, only the roots committed to on chain. So third parties can use it, for
    /// example to check a [`FinalityProof`](crate::consensus::FinalityProof).
    ///
    /// # Errors
    ///
    /// - [`AxSignatureError::UnknownPublicKeys`] if `proof` does not prove the signer's
    ///   public keys for `slot` under `roots`.
    /// - [`AxSignatureError::InvalidSignature`] if the signature is not valid.
    pub fn verify_with_proof(
        &self,
        roots: &AxEpochRoots,
        proof: &SlotKeysProof,
        signer: ValidatorIndex,
        slot: Slot,
        message: AxMessage,
    ) -> Result<(), AxSignatureError> {
        if !message.key_indices().contains(&self.key_index) {
            return Err(AxSignatureError::InvalidSignature);
        }
        if !proof.check(roots, signer, slot) {
            return Err(AxSignatureError::UnknownPublicKeys);
        }
        // NOTE: Indexing cannot panic, as the key index was checked against the message.
        let public_key = proof.slot_keys[usize::from(self.key_index)];
        self.verify_with_public_key(roots.cluster, public_key, signer, slot, message)
    }

    /// Verifies the signature against the one-time public key of its key.
    fn verify_with_public_key(
        &self,
        cluster: AxClusterTag,
        public_key: HashValue,
        signer: ValidatorIndex,
        slot: Slot,
        message: AxMessage,
    ) -> Result<(), AxSignatureError> {
        let key = key_id(cluster, signer, slot, self.key_index);
        let valid = match (&self.body, message.block_hash()) {
            (AxSignatureBody::Block(signature), Some(block_hash)) => {
                wots::verify(&public_key, key, block_hash, signature)
            }
            (AxSignatureBody::Preimage(preimage), None) => {
                wots::commitment(key, preimage) == public_key
            }
            _ => false,
        };
        if valid {
            Ok(())
        } else {
            Err(AxSignatureError::InvalidSignature)
        }
    }
}

/// One-time public keys of one validator for all slots of one epoch.
///
/// This is what a validator sends to all others before the epoch.
#[derive(SchemaWrite)]
pub struct EpochPublicKeys {
    /// Public keys by slot within the epoch, of at least one slot.
    slots: Vec<[HashValue; KEYS_PER_SLOT]>,
}

// SAFETY: `TYPE_META` is the default `Dynamic`, which carries no obligation.
// `read` writes `dst` only via the single `dst.write(...)` on its `Ok` path;
// every `?` and the early return give `Err` before `dst` is touched.
unsafe impl<'de, C: Config> SchemaRead<'de, C> for EpochPublicKeys {
    type Dst = Self;

    fn read(
        mut reader: impl wincode::io::Reader<'de>,
        dst: &mut MaybeUninit<Self::Dst>,
    ) -> wincode::ReadResult<()> {
        let slots = <Vec<[HashValue; KEYS_PER_SLOT]> as SchemaRead<'de, C>>::get(&mut reader)?;
        // NOTE: Keys of no slot have no Merkle root, see `Self::root`.
        if slots.is_empty() {
            return Err(wincode::ReadError::Custom("Ax public keys of no slot"));
        }
        dst.write(Self { slots });
        Ok(())
    }
}

impl EpochPublicKeys {
    /// Derives the public keys of a validator from its secret seed,
    /// for the epoch of `num_slots` slots starting at `first_slot`.
    fn generate(
        seed: &Seed,
        cluster: AxClusterTag,
        validator: ValidatorIndex,
        first_slot: Slot,
        num_slots: u64,
    ) -> Self {
        assert!(num_slots > 0);
        let slot_keys = |offset: u64| {
            let slot = Slot::new(first_slot.inner().saturating_add(offset));
            std::array::from_fn(|key_index| {
                public_key(seed, cluster, validator, slot, key_index as u8)
            })
        };
        let threads = std::thread::available_parallelism().map_or(1, usize::from) as u64;
        let per_thread = num_slots.div_ceil(threads).max(1);
        let slots = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..num_slots)
                .step_by(per_thread as usize)
                .map(|start| {
                    let end = start.saturating_add(per_thread).min(num_slots);
                    scope.spawn(move || (start..end).map(slot_keys).collect::<Vec<_>>())
                })
                .collect();
            let chunks = handles.into_iter().map(|handle| {
                handle
                    .join()
                    .expect("key generation does not panic, it only hashes")
            });
            chunks.flatten().collect()
        });
        Self { slots }
    }

    /// Returns the root of the Merkle tree over all public keys, with one leaf per slot.
    ///
    /// This is what a validator commits to on chain before the epoch,
    /// so that others can check the public keys they received from it.
    ///
    /// NOTE: This is a full-length hash, unlike the hash values of the one-time signatures.
    /// Those only have to withstand the search for a preimage. Here, the validator choosing
    /// the public keys must not find two sets of them with the same root, a collision,
    /// or it could have different validators hold different public keys for it.
    #[must_use]
    pub fn root(&self) -> Hash {
        let leaves: Vec<&[u8]> = self.slots.iter().map(|keys| keys.as_flattened()).collect();
        MerkleTree::<&[u8], Hash, Vec<Hash>>::new(&leaves).get_root()
    }
}

/// One validator's one-time public keys of one slot, with the Merkle path from them
/// to the root of all its public keys for the epoch.
///
/// This lets anyone who knows the root check signatures of the slot, see
/// [`AxSignature::verify_with_proof`].
#[derive(Clone, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
pub struct SlotKeysProof {
    /// The validator's public keys of the slot.
    slot_keys: [HashValue; KEYS_PER_SLOT],
    /// Merkle path from the slot's leaf to the root.
    path: Vec<Hash>,
}

impl SlotKeysProof {
    /// Returns `true` iff these are the public keys of `validator` for `slot` under `roots`.
    fn check(&self, roots: &AxEpochRoots, validator: ValidatorIndex, slot: Slot) -> bool {
        let Some(root) = roots.roots.get(validator.as_usize()) else {
            return false;
        };
        let Some(offset) = slot.inner().checked_sub(roots.first_slot.inner()) else {
            return false;
        };
        if offset >= roots.num_slots {
            return false;
        }
        let leaf: &[u8] = self.slot_keys.as_flattened();
        // NOTE: `usize` has 64 bits, see the crate root.
        MerkleTree::<&[u8], Hash, Vec<Hash>>::check_proof(&leaf, offset as usize, root, &self.path)
    }
}

/// Roots of the one-time public keys of all validators for one epoch.
///
/// This is what the validators committed to on chain before the epoch,
/// so it is the same for all validators, like the validator set of the epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AxEpochRoots {
    /// The cluster the epoch is of.
    cluster: AxClusterTag,
    /// First slot of the epoch.
    first_slot: Slot,
    /// Number of slots of the epoch.
    num_slots: u64,
    /// Root of each validator's public keys, see [`EpochPublicKeys::root`].
    roots: Vec<Hash>,
}

impl AxEpochRoots {
    /// Creates the roots for the epoch of `num_slots` slots starting at `first_slot`
    /// in the given cluster.
    ///
    /// `roots` holds the root of each validator's public keys, in order of validator index.
    #[must_use]
    pub const fn new(
        cluster: AxClusterTag,
        first_slot: Slot,
        num_slots: u64,
        roots: Vec<Hash>,
    ) -> Self {
        Self {
            cluster,
            first_slot,
            num_slots,
            roots,
        }
    }

    /// Returns the first slot of the epoch.
    #[must_use]
    pub const fn first_slot(&self) -> Slot {
        self.first_slot
    }

    /// Returns the number of slots of the epoch.
    #[must_use]
    pub const fn num_slots(&self) -> u64 {
        self.num_slots
    }

    /// Returns the number of validators there is a root for.
    #[must_use]
    pub const fn num_validators(&self) -> usize {
        self.roots.len()
    }
}

/// Different errors returned from [`AxEpochKeys::insert`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum AxKeysError {
    /// The validator has no root for the epoch.
    #[error("validator has no root for the epoch")]
    UnknownValidator,
    /// The public keys are not for exactly the slots of the epoch.
    #[error("public keys do not cover the slots of the epoch")]
    WrongNumberOfSlots,
    /// The public keys do not hash to the root the validator committed to.
    #[error("public keys do not match the root of the validator")]
    RootMismatch,
}

/// The one-time public keys of all validators for one epoch, as held by one validator.
///
/// It starts out without any public keys. Those are added as the validator receives them,
/// all at once, see [`AxEpochKeys::insert`], or slot by slot with a Merkle proof each, see
/// [`AxEpochKeys::insert_slot`]. Until then, signatures of their owner do not verify.
///
/// Clones share what was received.
#[derive(Clone)]
pub struct AxEpochKeys {
    /// What the public keys are checked against.
    roots: Arc<AxEpochRoots>,
    /// Public keys received so far, by validator.
    keys: Arc<[ValidatorKeys]>,
}

/// One validator's public keys, as far as they were received.
#[derive(Default)]
struct ValidatorKeys {
    /// All of them, once all slots were received.
    complete: OnceLock<Arc<EpochPublicKeys>>,
    /// Slots received one by one so far, until all are.
    partial: Mutex<Option<PartialKeys>>,
    /// The Merkle tree over all of them, built on the first proof asked for.
    ///
    /// Leaves hash the same as in [`EpochPublicKeys::root`], whatever their type.
    tree: OnceLock<MerkleTree<Vec<u8>, Hash, Vec<Hash>>>,
}

/// Public keys of some slots of one validator, each checked against its root.
struct PartialKeys {
    slots: Vec<Option<[HashValue; KEYS_PER_SLOT]>>,
    /// Number of slots received.
    received: u64,
}

impl AxEpochKeys {
    /// Creates an empty set of public keys for the epoch with the given roots.
    #[must_use]
    pub fn new(roots: Arc<AxEpochRoots>) -> Self {
        let keys = roots
            .roots
            .iter()
            .map(|_| ValidatorKeys::default())
            .collect();
        Self { roots, keys }
    }

    /// Stores the public keys received from a validator.
    ///
    /// If public keys of that validator are stored already, those are kept.
    ///
    /// # Errors
    ///
    /// - [`AxKeysError::UnknownValidator`] if there is no root for the validator.
    /// - [`AxKeysError::WrongNumberOfSlots`] if `keys` are not for exactly the slots of
    ///   the epoch.
    /// - [`AxKeysError::RootMismatch`] if `keys` do not hash to the root of the validator.
    pub fn insert(
        &self,
        validator: ValidatorIndex,
        keys: Arc<EpochPublicKeys>,
    ) -> Result<(), AxKeysError> {
        let index = validator.as_usize();
        let (Some(root), Some(stored)) = (self.roots.roots.get(index), self.keys.get(index)) else {
            return Err(AxKeysError::UnknownValidator);
        };
        // cheap to tell, unlike a mismatch of the root
        if keys.slots.len() as u64 != self.roots.num_slots {
            return Err(AxKeysError::WrongNumberOfSlots);
        }
        if &keys.root() != root {
            return Err(AxKeysError::RootMismatch);
        }
        stored.complete.get_or_init(|| keys);
        *stored.partial.lock() = None;
        Ok(())
    }

    /// Stores a validator's public keys of one slot, received with their Merkle path.
    ///
    /// Once all slots of the validator are stored, its public keys are complete, as if
    /// passed to [`Self::insert`].
    ///
    /// # Errors
    ///
    /// - [`AxKeysError::UnknownValidator`] if there is no root for the validator.
    /// - [`AxKeysError::WrongNumberOfSlots`] if `slot` is not in the epoch.
    /// - [`AxKeysError::RootMismatch`] if `proof` does not prove the public keys of `slot`
    ///   under the validator's root.
    pub fn insert_slot(
        &self,
        validator: ValidatorIndex,
        slot: Slot,
        proof: &SlotKeysProof,
    ) -> Result<(), AxKeysError> {
        let stored = self
            .keys
            .get(validator.as_usize())
            .ok_or(AxKeysError::UnknownValidator)?;
        let offset = self.offset(slot).ok_or(AxKeysError::WrongNumberOfSlots)?;
        if !proof.check(&self.roots, validator, slot) {
            return Err(AxKeysError::RootMismatch);
        }
        if stored.complete.get().is_some() {
            return Ok(());
        }
        let mut partial = stored.partial.lock();
        let num_slots = self.roots.num_slots;
        let keys = partial.get_or_insert_with(|| PartialKeys {
            // NOTE: `usize` has 64 bits, see the crate root.
            slots: vec![None; num_slots as usize],
            received: 0,
        });
        let entry = &mut keys.slots[offset];
        if entry.is_none() {
            *entry = Some(proof.slot_keys);
            keys.received = keys.received.saturating_add(1);
        }
        if keys.received == num_slots {
            let slots = keys.slots.iter().flatten().copied().collect();
            stored
                .complete
                .get_or_init(|| Arc::new(EpochPublicKeys { slots }));
            *partial = None;
        }
        drop(partial);
        Ok(())
    }

    /// Returns `true` iff the validator's public keys were received and checked.
    #[must_use]
    pub fn has_public_keys(&self, validator: ValidatorIndex) -> bool {
        self.keys
            .get(validator.as_usize())
            .is_some_and(|keys| keys.complete.get().is_some())
    }

    /// Returns up to `max` slots of the epoch whose public keys of `validator` were not
    /// received yet, earliest first.
    #[must_use]
    pub fn missing_slots(&self, validator: ValidatorIndex, max: usize) -> Vec<Slot> {
        let Some(stored) = self.keys.get(validator.as_usize()) else {
            return Vec::new();
        };
        if stored.complete.get().is_some() {
            return Vec::new();
        }
        let first = self.roots.first_slot.inner();
        let partial = stored.partial.lock();
        (0..self.roots.num_slots)
            .filter(|offset| {
                partial
                    .as_ref()
                    .is_none_or(|keys| keys.slots[*offset as usize].is_none())
            })
            .take(max)
            .map(|offset| Slot::new(first.saturating_add(offset)))
            .collect()
    }

    /// Returns a validator's public keys of a slot, with the Merkle path to its root.
    ///
    /// Returns `None` if the validator's public keys were not all received, or the slot is
    /// not in the epoch.
    ///
    /// The validator's Merkle tree, which takes one hash per slot of the epoch, is built
    /// on the first call and kept.
    #[must_use]
    pub fn slot_keys_proof(&self, validator: ValidatorIndex, slot: Slot) -> Option<SlotKeysProof> {
        let stored = self.keys.get(validator.as_usize())?;
        let keys = stored.complete.get()?;
        let offset = self.offset(slot)?;
        let slot_keys = *keys.slots.get(offset)?;
        let tree = stored.tree.get_or_init(|| {
            let leaves: Vec<Vec<u8>> = keys
                .slots
                .iter()
                .map(|keys| keys.as_flattened().to_vec())
                .collect();
            MerkleTree::new(&leaves)
        });
        Some(SlotKeysProof {
            slot_keys,
            path: tree.create_proof(offset),
        })
    }

    /// Returns the roots these keys are checked against.
    #[must_use]
    pub fn roots(&self) -> &AxEpochRoots {
        &self.roots
    }

    /// Returns the offset of `slot` in the epoch, if it is in it.
    fn offset(&self, slot: Slot) -> Option<usize> {
        let offset = slot.inner().checked_sub(self.roots.first_slot.inner())?;
        // NOTE: `usize` has 64 bits, see the crate root.
        (offset < self.roots.num_slots).then_some(offset as usize)
    }

    /// Looks up one of a validator's one-time public keys.
    fn public_key(
        &self,
        validator: ValidatorIndex,
        slot: Slot,
        key_index: u8,
    ) -> Option<HashValue> {
        let stored = self.keys.get(validator.as_usize())?;
        let offset = self.offset(slot)?;
        let slot_keys = match stored.complete.get() {
            Some(keys) => *keys.slots.get(offset)?,
            None => stored.partial.lock().as_ref()?.slots[offset]?,
        };
        slot_keys.get(usize::from(key_index)).copied()
    }
}

impl std::fmt::Debug for EpochPublicKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EpochPublicKeys")
            .field("num_slots", &self.slots.len())
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for AxEpochKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let received = self
            .keys
            .iter()
            .filter(|keys| keys.complete.get().is_some());
        f.debug_struct("AxEpochKeys")
            .field("first_slot", &self.roots.first_slot)
            .field("num_slots", &self.roots.num_slots)
            .field("validators", &self.keys.len())
            .field("received", &received.count())
            .finish()
    }
}

/// Signs votes and approvals of one validator with Ax.
///
/// All one-time keys are derived from a secret seed.
/// The signer remembers which message each key signed, and never has
/// a key sign a second message, see [`AxSigner::sign`].
pub struct AxSigner {
    /// Secret all one-time keys are derived from.
    seed: Seed,
    /// The cluster this signs in.
    cluster: AxClusterTag,
    /// The validator this signs for.
    validator: ValidatorIndex,
    state: Mutex<SignerState>,
}

#[derive(Default)]
struct SignerState {
    /// The used keys, and the first slot that can still be signed for.
    ///
    /// Which keys of earlier slots were used is forgotten, so nothing is signed for them.
    keys: UsedKeys,
    /// Log every newly used key goes to before its signature is handed out, if any.
    log: Option<UsedKeyLog>,
}

/// Number of slots for which used keys are remembered.
///
/// Older slots are long decided. [`AxSigner::sign`] refuses to sign for them.
pub const USED_KEYS_RETENTION_SLOTS: u64 = 4096;

impl AxSigner {
    /// Creates a signer for the validator in the given cluster,
    /// deriving all its keys from `seed`.
    #[must_use]
    pub fn new(seed: [u8; 32], cluster: AxClusterTag, validator: ValidatorIndex) -> Self {
        Self {
            seed: Seed(seed),
            cluster,
            validator,
            state: Mutex::new(SignerState::default()),
        }
    }

    /// Creates a signer like [`Self::new`], which records the keys it uses in the log at
    /// `path`, and remembers those recorded there before.
    ///
    /// The log has to exist, see [`used_keys::create`]. Every key is recorded and flushed
    /// to disk before its signature is handed out, so a restarted signer never signs a
    /// second message with a used key, as long as it is given the same log. If recording
    /// a key fails, the signer refuses to sign anything until it is created anew.
    ///
    /// # Errors
    ///
    /// Returns [`UsedKeyLogError`] if the log is missing, cannot be opened, belongs to
    /// another signer, or is damaged, see [`used_keys`].
    pub fn with_used_key_log(
        seed: [u8; 32],
        cluster: AxClusterTag,
        validator: ValidatorIndex,
        path: &Path,
    ) -> Result<Self, UsedKeyLogError> {
        let (log, keys) = UsedKeyLog::open(path, cluster, validator, USED_KEYS_RETENTION_SLOTS)?;
        Ok(Self {
            seed: Seed(seed),
            cluster,
            validator,
            state: Mutex::new(SignerState {
                keys,
                log: Some(log),
            }),
        })
    }

    /// Returns the cluster this signs in.
    #[must_use]
    pub const fn cluster(&self) -> AxClusterTag {
        self.cluster
    }

    /// Returns the validator this signs for.
    #[must_use]
    pub const fn validator(&self) -> ValidatorIndex {
        self.validator
    }

    /// Derives the public keys for the epoch of `num_slots` slots starting at `first_slot`.
    ///
    /// Others need them to verify what this signer signs for the slots of that epoch.
    ///
    /// This is expensive, about 0.3 ms per slot on a single core.
    /// The work is spread over all available cores.
    ///
    /// # Panics
    ///
    /// Panics if `num_slots` is zero.
    #[must_use]
    pub fn epoch_public_keys(&self, first_slot: Slot, num_slots: u64) -> EpochPublicKeys {
        let Self {
            seed,
            cluster,
            validator,
            ..
        } = self;
        EpochPublicKeys::generate(seed, *cluster, *validator, first_slot, num_slots)
    }

    /// Signs a message for the given slot.
    ///
    /// Signing the same message again gives the same signature.
    ///
    /// Returns `None` if all keys for this kind of message already signed other messages
    /// in this slot. A correct validator never gets there, as it never sends that many
    /// different messages of one kind in a slot. For the same reason, returns `None` for
    /// a [`AxMessage::NotarVote`] in a slot with a [`AxMessage::SkipVote`], and vice versa.
    ///
    /// Also returns `None` for slots more than [`USED_KEYS_RETENTION_SLOTS`] before the
    /// highest slot signed for so far, as it is no longer known which of their keys were used.
    /// So signing for a slot far in the future gives up signing for every slot until then,
    /// for good if the signer has a used-key log: callers only sign for current slots.
    ///
    /// With a used-key log, also returns `None` if recording the key fails, and from then
    /// on, see [`Self::with_used_key_log`].
    #[must_use]
    pub fn sign(&self, slot: Slot, message: AxMessage) -> Option<AxSignature> {
        // pick the key that already signed this message, or else the first unused one
        let signed_hash = message.block_hash().copied().unwrap_or_default();
        let key_index = {
            let mut guard = self.state.lock();
            let state = &mut *guard;
            if slot < state.keys.first_signable_slot {
                return None;
            }
            // NOTE: After a failed append, a key in memory may be missing from the log.
            // Handing out its signature again, say for a retried vote, would leave the
            // key free to sign another message after a restart.
            if state.log.as_ref().is_some_and(UsedKeyLog::has_failed) {
                log::error!("refusing to sign: an earlier write to the used-key log failed");
                return None;
            }
            // NOTE: A correct validator casts one of a notarization and a skip vote per
            // slot (Algorithm 2), so signing both would be slashable. Refusing here, under
            // the lock, settles races between votor and a leader's block commitment.
            let excluded = match message {
                AxMessage::NotarVote(_) => Some(AxMessage::SkipVote),
                AxMessage::SkipVote => Some(AxMessage::NotarVote([0; 32])),
                _ => None,
            };
            if let Some(excluded) = excluded {
                let excluded_key = (slot, excluded.key_indices().start);
                if state.keys.used.contains_key(&excluded_key) {
                    return None;
                }
            }
            let mut indices = message.key_indices();
            let key_index = indices.find(|index| {
                let signed = state.keys.used.get(&(slot, *index));
                signed.is_none_or(|signed| *signed == signed_hash)
            })?;
            let newly_used = state
                .keys
                .used
                .insert((slot, key_index), signed_hash)
                .is_none();
            // NOTE: The key counts as used from here on, even if recording it fails.
            if newly_used
                && let Some(log) = &mut state.log
                && let Err(err) = log.append(slot, key_index, &signed_hash)
            {
                log::error!("withholding Ax signature, as recording its key failed: {err}");
                return None;
            }
            // forget old slots, and with that give up signing for them for good
            let oldest = Slot::new(slot.inner().saturating_sub(USED_KEYS_RETENTION_SLOTS));
            used_keys::forget_before(&mut state.keys, oldest);
            if let Some(log) = &mut state.log
                && log.wants_compaction()
                && let Err(err) = log.compact(self.cluster, self.validator, &state.keys)
            {
                // the log keeps growing, but stays correct
                log::warn!("compacting the used-key log failed: {err}");
            }
            drop(guard);
            key_index
        };

        let key = key_id(self.cluster, self.validator, slot, key_index);
        let body = match message.block_hash() {
            Some(block_hash) => {
                AxSignatureBody::Block(Box::new(wots::sign(&self.seed, key, block_hash)))
            }
            None => AxSignatureBody::Preimage(wots::preimage(&self.seed, key)),
        };
        Some(AxSignature { key_index, body })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::wots::HASH_BYTES;
    use super::*;

    const SLOTS_PER_EPOCH: u64 = 4;
    const CLUSTER: AxClusterTag = AxClusterTag::new(&[42; 32]);

    fn signer(validator: u64) -> AxSigner {
        let seed = [validator as u8 + 1; 32];
        AxSigner::new(seed, CLUSTER, ValidatorIndex::new(validator))
    }

    fn public_keys(signer: &AxSigner, first_slot: Slot) -> Arc<EpochPublicKeys> {
        Arc::new(signer.epoch_public_keys(first_slot, SLOTS_PER_EPOCH))
    }

    // what happens before an epoch: all signers, in order of validator index, derive their
    // public keys and commit to the roots, then a validator receives all of the public keys
    fn exchange(signers: &[&AxSigner], first_slot: Slot) -> AxEpochKeys {
        let public_keys: Vec<_> = signers.iter().map(|s| public_keys(s, first_slot)).collect();
        let roots = public_keys.iter().map(|keys| keys.root()).collect();
        let roots = AxEpochRoots::new(CLUSTER, first_slot, SLOTS_PER_EPOCH, roots);
        let keys = AxEpochKeys::new(Arc::new(roots));
        for (validator, public_keys) in public_keys.into_iter().enumerate() {
            let validator = ValidatorIndex::new(validator as u64);
            keys.insert(validator, public_keys).unwrap();
        }
        keys
    }

    fn setup() -> (AxEpochKeys, AxSigner) {
        let signer = signer(0);
        let keys = exchange(&[&signer], Slot::new(0));
        (keys, signer)
    }

    // one message of every kind, those about a block being about the one with the given hash
    fn all_messages(block_hash: [u8; 32]) -> [AxMessage; 9] {
        [
            AxMessage::NotarVote(block_hash),
            AxMessage::NotarFallbackVote(block_hash),
            AxMessage::NotarApproval(block_hash),
            AxMessage::NotarFallbackApproval(block_hash),
            AxMessage::SkipVote,
            AxMessage::SkipFallbackVote,
            AxMessage::SkipApproval,
            AxMessage::FinalVote,
            AxMessage::FinalApproval,
        ]
    }

    const INVALID: Result<(), AxSignatureError> = Err(AxSignatureError::InvalidSignature);
    const UNKNOWN: Result<(), AxSignatureError> = Err(AxSignatureError::UnknownPublicKeys);

    #[test]
    fn key_indices_partition_slot_keys() {
        let messages = all_messages([7; 32]);
        let indices = messages.iter().flat_map(AxMessage::key_indices);
        let expected: Vec<u8> = (0..KEYS_PER_SLOT as u8).collect();
        assert_eq!(indices.collect::<Vec<_>>(), expected);
        for message in messages {
            let block_keys = message.key_indices().end <= BLOCK_KEYS_PER_SLOT;
            assert_eq!(message.block_hash().is_some(), block_keys);
        }
    }

    #[test]
    fn sign_and_verify_all_messages() {
        let (keys, _) = setup();
        let v = ValidatorIndex::new(0);
        let slot = Slot::new(1);
        for message in all_messages([7; 32]) {
            // a fresh signer, as one signer casts one of a notarization and a skip vote
            let sig = signer(0).sign(slot, message).unwrap();
            assert_eq!(sig.verify(&keys, v, slot, message), Ok(()));

            // as another kind of message or about another block, for another slot or signer
            let others = all_messages([7; 32])
                .into_iter()
                .chain(all_messages([8; 32]));
            for other in others.filter(|other| *other != message) {
                assert_eq!(sig.verify(&keys, v, slot, other), INVALID);
            }
            assert_eq!(sig.verify(&keys, v, slot.next(), message), INVALID);
            let other = ValidatorIndex::new(1);
            assert_eq!(sig.verify(&keys, other, slot, message), UNKNOWN);
        }
    }

    #[test]
    fn signature_serialization() {
        let (keys, _) = setup();
        let v = ValidatorIndex::new(0);
        let slot = Slot::new(1);
        for message in all_messages([7; 32]) {
            // a fresh signer, as one signer casts one of a notarization and a skip vote
            let sig = signer(0).sign(slot, message).unwrap();
            let bytes = crate::serialize(&sig);
            // nothing but the key index on top of the one-time signature or the preimage
            let body = match message.block_hash() {
                Some(_) => wots::SIGNATURE_BYTES,
                None => HASH_BYTES,
            };
            assert_eq!(bytes.len(), 1 + body);
            assert_eq!(wincode::deserialize::<AxSignature>(&bytes).unwrap(), sig);

            // the key index tells which kind of signature follows, if it is one of a slot's keys
            for key_index in 0..=u8::MAX {
                let mut bytes = bytes.clone();
                bytes[0] = key_index;
                let parsed = wincode::deserialize::<AxSignature>(&bytes);
                if usize::from(key_index) >= KEYS_PER_SLOT {
                    parsed.unwrap_err();
                } else if let Ok(other) = parsed {
                    let valid = other.verify(&keys, v, slot, message).is_ok();
                    assert_eq!(valid, key_index == sig.key_index);
                }
            }
        }
    }

    #[test]
    fn keys_are_never_reused() {
        let (keys, signer) = setup();
        let v = ValidatorIndex::new(0);
        let slot = Slot::new(1);

        // one notar vote per slot, signing it again is fine
        let first = signer.sign(slot, AxMessage::NotarVote([1; 32])).unwrap();
        let again = signer.sign(slot, AxMessage::NotarVote([1; 32]));
        assert_eq!(again, Some(first));
        assert_eq!(signer.sign(slot, AxMessage::NotarVote([2; 32])), None);
        // other slots have their own key
        let next_slot = signer.sign(slot.next(), AxMessage::NotarVote([2; 32]));
        assert!(next_slot.is_some());

        // three notar-fallback votes per slot, each with its own key
        let mut sigs = Vec::new();
        for block in 1..=3 {
            let message = AxMessage::NotarFallbackVote([block; 32]);
            let sig = signer.sign(slot, message).unwrap();
            assert_eq!(sig.verify(&keys, v, slot, message), Ok(()));
            sigs.push(sig);
        }
        let key_indices: BTreeSet<u8> = sigs.iter().map(|sig| sig.key_index).collect();
        assert_eq!(key_indices.len(), 3);
        let fourth = signer.sign(slot, AxMessage::NotarFallbackVote([4; 32]));
        assert_eq!(fourth, None);
        // signing one of them again uses the same key as before
        let again = signer.sign(slot, AxMessage::NotarFallbackVote([2; 32]));
        assert_eq!(again.as_ref(), Some(&sigs[1]));

        // four notar-fallback approvals
        for block in 1..=4 {
            let sig = signer.sign(slot, AxMessage::NotarFallbackApproval([block; 32]));
            assert!(sig.is_some());
        }
        let fifth = signer.sign(slot, AxMessage::NotarFallbackApproval([5; 32]));
        assert_eq!(fifth, None);
    }

    #[test]
    fn validators_have_different_keys() {
        let (signer0, signer1) = (signer(0), signer(1));
        let keys = exchange(&[&signer0, &signer1], Slot::new(0));
        let (v0, v1) = (ValidatorIndex::new(0), ValidatorIndex::new(1));
        let slot = Slot::new(1);
        let sig0 = signer0.sign(slot, AxMessage::FinalVote).unwrap();
        let sig1 = signer1.sign(slot, AxMessage::FinalVote).unwrap();
        assert_eq!(sig0.verify(&keys, v0, slot, AxMessage::FinalVote), Ok(()));
        assert_eq!(sig1.verify(&keys, v1, slot, AxMessage::FinalVote), Ok(()));
        assert_eq!(sig0.verify(&keys, v1, slot, AxMessage::FinalVote), INVALID);
        assert_ne!(keys.roots.roots[0], keys.roots.roots[1]);
    }

    #[test]
    fn clusters_have_different_keys() {
        // the same seed and validator index in two clusters
        let (seed, v, first_slot) = ([1; 32], ValidatorIndex::new(0), Slot::new(0));
        let other_cluster = AxClusterTag::new(&[43; 32]);
        let signer = AxSigner::new(seed, CLUSTER, v);
        let other_signer = AxSigner::new(seed, other_cluster, v);
        let keys = exchange(&[&signer], first_slot);
        let in_other_cluster = |public_keys: Arc<EpochPublicKeys>| {
            let roots = vec![public_keys.root()];
            let roots = AxEpochRoots::new(other_cluster, first_slot, SLOTS_PER_EPOCH, roots);
            let keys = AxEpochKeys::new(Arc::new(roots));
            keys.insert(v, public_keys).unwrap();
            keys
        };
        let other_keys = in_other_cluster(public_keys(&other_signer, first_slot));
        // a validator that commits to its public keys of one cluster in the other one
        let same_keys = in_other_cluster(public_keys(&signer, first_slot));

        let slot = Slot::new(1);
        for message in all_messages([7; 32]) {
            // a fresh signer, as one signer casts one of a notarization and a skip vote
            let sig = AxSigner::new(seed, CLUSTER, v).sign(slot, message).unwrap();
            assert_eq!(sig.verify(&keys, v, slot, message), Ok(()));
            assert_eq!(sig.verify(&other_keys, v, slot, message), INVALID);
            assert_eq!(sig.verify(&same_keys, v, slot, message), INVALID);

            // signing in both clusters reveals nothing of one key twice
            let other_signer = AxSigner::new(seed, other_cluster, v);
            let other_sig = other_signer.sign(slot, message).unwrap();
            assert_eq!(other_sig.verify(&other_keys, v, slot, message), Ok(()));
            assert_ne!(other_sig, sig);
        }
    }

    #[test]
    fn cluster_tag_is_the_start_of_the_identifier() {
        let mut cluster_id = [42; 32];
        cluster_id[CLUSTER_TAG_BYTES] = 0;
        assert_eq!(AxClusterTag::new(&cluster_id), CLUSTER);
        cluster_id[CLUSTER_TAG_BYTES - 1] = 0;
        assert_ne!(AxClusterTag::new(&cluster_id), CLUSTER);
    }

    #[test]
    fn epochs_have_different_keys() {
        let (keys, signer) = setup();
        let v = ValidatorIndex::new(0);
        let far_slot = Slot::new(5 * SLOTS_PER_EPOCH + 1);
        let sig = signer.sign(far_slot, AxMessage::SkipVote).unwrap();
        // the public keys of the first epoch are of no use for the slots of a later one
        assert_eq!(sig.verify(&keys, v, far_slot, AxMessage::SkipVote), UNKNOWN);

        let far_keys = exchange(&[&signer], Slot::new(5 * SLOTS_PER_EPOCH));
        assert_eq!(
            sig.verify(&far_keys, v, far_slot, AxMessage::SkipVote),
            Ok(())
        );
        assert_ne!(far_keys.roots.roots, keys.roots.roots);
        // nor are those of the later epoch for the slots before and after it
        for slot in [Slot::new(1), Slot::new(6 * SLOTS_PER_EPOCH)] {
            let sig = signer.sign(slot, AxMessage::SkipVote).unwrap();
            assert_eq!(sig.verify(&far_keys, v, slot, AxMessage::SkipVote), UNKNOWN);
        }
    }

    #[test]
    fn unknown_keys_do_not_verify() {
        let (signer0, signer1) = (signer(0), signer(1));
        let first_slot = Slot::new(0);
        let (keys0, keys1) = (
            public_keys(&signer0, first_slot),
            public_keys(&signer1, first_slot),
        );
        let roots = vec![keys0.root(), keys1.root()];
        let roots = AxEpochRoots::new(CLUSTER, first_slot, SLOTS_PER_EPOCH, roots);
        let keys = AxEpochKeys::new(Arc::new(roots));
        let (v0, v1) = (ValidatorIndex::new(0), ValidatorIndex::new(1));
        let slot = Slot::new(1);
        let sig = signer0.sign(slot, AxMessage::SkipVote).unwrap();

        // not until the public keys of the signer were received, whoever else's were
        assert_eq!(sig.verify(&keys, v0, slot, AxMessage::SkipVote), UNKNOWN);
        keys.insert(v1, keys1).unwrap();
        assert_eq!(sig.verify(&keys, v0, slot, AxMessage::SkipVote), UNKNOWN);
        keys.insert(v0, keys0).unwrap();
        assert_eq!(sig.verify(&keys, v0, slot, AxMessage::SkipVote), Ok(()));
        // and never for a validator that is not part of the epoch
        let stranger = ValidatorIndex::new(9);
        assert_eq!(
            sig.verify(&keys, stranger, slot, AxMessage::SkipVote),
            UNKNOWN
        );
    }

    #[test]
    fn public_keys_are_checked_against_root() {
        let (signer0, signer1) = (signer(0), signer(1));
        let first_slot = Slot::new(0);
        let (keys0, keys1) = (
            public_keys(&signer0, first_slot),
            public_keys(&signer1, first_slot),
        );
        let roots = vec![keys0.root(), keys1.root()];
        let roots = AxEpochRoots::new(CLUSTER, first_slot, SLOTS_PER_EPOCH, roots);
        let keys = AxEpochKeys::new(Arc::new(roots));
        let (v0, v1) = (ValidatorIndex::new(0), ValidatorIndex::new(1));

        // public keys of another validator, of another epoch, or for a validator without root
        let mismatch = Err(AxKeysError::RootMismatch);
        assert_eq!(keys.insert(v0, Arc::clone(&keys1)), mismatch);
        let next_epoch = public_keys(&signer0, Slot::new(SLOTS_PER_EPOCH));
        assert_eq!(keys.insert(v0, next_epoch), mismatch);
        let stranger = ValidatorIndex::new(2);
        let unknown = Err(AxKeysError::UnknownValidator);
        assert_eq!(keys.insert(stranger, Arc::clone(&keys0)), unknown);

        // the right ones, also when they are received again
        assert_eq!(keys.insert(v0, Arc::clone(&keys0)), Ok(()));
        assert_eq!(keys.insert(v0, keys0), Ok(()));
        assert_eq!(keys.insert(v1, keys1), Ok(()));
    }

    #[test]
    fn public_keys_have_to_cover_the_epoch() {
        // neither a slot too few nor one too many, not even a copy of the last one,
        // which a Merkle tree that pairs an odd node out with itself would not notice
        let signer = signer(0);
        let odd = signer.epoch_public_keys(Slot::new(0), 3);
        let mut slots = odd.slots.clone();
        slots.push(odd.slots[2]);
        let padded = EpochPublicKeys { slots };
        assert_ne!(padded.root(), odd.root());
        let short = signer.epoch_public_keys(Slot::new(0), 2);
        assert_ne!(short.root(), odd.root());

        let roots = AxEpochRoots::new(CLUSTER, Slot::new(0), 3, vec![odd.root()]);
        let keys = AxEpochKeys::new(Arc::new(roots));
        let v = ValidatorIndex::new(0);
        let wrong = Err(AxKeysError::WrongNumberOfSlots);
        assert_eq!(keys.insert(v, Arc::new(padded)), wrong);
        assert_eq!(keys.insert(v, Arc::new(short)), wrong);
        assert_eq!(keys.insert(v, Arc::new(odd)), Ok(()));
    }

    #[test]
    fn forgotten_slots_are_never_signed_for() {
        let (_, signer) = setup();
        let (old, recent) = (Slot::new(1), Slot::new(10));
        let far = Slot::new(recent.inner() + USED_KEYS_RETENTION_SLOTS);
        let first = signer.sign(old, AxMessage::NotarVote([1; 32]));
        assert!(first.is_some());

        // signing far ahead forgets which keys of the old slot were used,
        // so not even the same message is signed for it again
        assert!(signer.sign(far, AxMessage::SkipVote).is_some());
        assert_eq!(signer.sign(old, AxMessage::NotarVote([2; 32])), None);
        assert_eq!(signer.sign(old, AxMessage::NotarVote([1; 32])), None);
        assert_eq!(signer.sign(old, AxMessage::SkipVote), None);

        // slots within the retention window are unaffected, and so are later ones
        let first = signer.sign(recent, AxMessage::NotarVote([1; 32]));
        assert!(first.is_some());
        assert_eq!(signer.sign(recent, AxMessage::NotarVote([2; 32])), None);
        // going back to an earlier slot does not bring forgotten slots back
        assert_eq!(signer.sign(old, AxMessage::FinalVote), None);
    }

    #[test]
    fn used_keys_survive_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("used.log");
        let seed = [1; 32];
        let v = ValidatorIndex::new(0);
        let slot = Slot::new(5);
        used_keys::create(&path, CLUSTER, v).unwrap();
        let signer = AxSigner::with_used_key_log(seed, CLUSTER, v, &path).unwrap();
        let first = signer.sign(slot, AxMessage::NotarVote([1; 32])).unwrap();
        assert!(signer.sign(slot, AxMessage::FinalVote).is_some());
        drop(signer);

        // after a restart, the same messages give the same signatures, others none
        let signer = AxSigner::with_used_key_log(seed, CLUSTER, v, &path).unwrap();
        assert_eq!(
            signer.sign(slot, AxMessage::NotarVote([1; 32])),
            Some(first)
        );
        assert_eq!(signer.sign(slot, AxMessage::NotarVote([2; 32])), None);
        // keys not used before the restart are still available
        assert!(signer.sign(slot, AxMessage::SkipFallbackVote).is_some());
    }

    #[test]
    fn forgotten_slots_stay_forgotten_after_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("used.log");
        let v = ValidatorIndex::new(0);
        used_keys::create(&path, CLUSTER, v).unwrap();
        let signer = AxSigner::with_used_key_log([1; 32], CLUSTER, v, &path).unwrap();
        let late = Slot::new(USED_KEYS_RETENTION_SLOTS + 10);
        assert!(signer.sign(late, AxMessage::SkipVote).is_some());
        drop(signer);
        let signer = AxSigner::with_used_key_log([1; 32], CLUSTER, v, &path).unwrap();
        assert_eq!(signer.sign(Slot::new(5), AxMessage::SkipVote), None);
    }

    #[test]
    fn missing_used_key_log_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("used.log");
        let v = ValidatorIndex::new(0);
        let signer = AxSigner::with_used_key_log([1; 32], CLUSTER, v, &path);
        assert!(matches!(signer, Err(UsedKeyLogError::Missing)));
    }

    #[test]
    fn no_signature_after_failed_append() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("used.log");
        let v = ValidatorIndex::new(0);
        used_keys::create(&path, CLUSTER, v).unwrap();
        let signer = AxSigner::with_used_key_log([1; 32], CLUSTER, v, &path).unwrap();
        let slot = Slot::new(5);
        assert!(signer.sign(slot, AxMessage::SkipVote).is_some());

        signer
            .state
            .lock()
            .log
            .as_mut()
            .unwrap()
            .fail_writes_for_test();
        let message = AxMessage::NotarFallbackVote([1; 32]);
        assert_eq!(signer.sign(slot, message), None);
        // a retry of the same message, whose key is used in memory only, gets nothing
        assert_eq!(signer.sign(slot, message), None);
        // nor does any other message, nor a message signed before
        assert_eq!(signer.sign(slot, AxMessage::SkipVote), None);
        assert_eq!(signer.sign(Slot::new(6), AxMessage::FinalVote), None);
    }

    /// Returns keys of all validators of a small epoch, and a signer of validator 1.
    fn epoch_keys_for_proofs() -> (AxEpochKeys, AxSigner) {
        let signers: Vec<_> = (0..3)
            .map(|v| AxSigner::new([v as u8; 32], CLUSTER, ValidatorIndex::new(v)))
            .collect();
        let public_keys: Vec<_> = signers
            .iter()
            .map(|signer| Arc::new(signer.epoch_public_keys(Slot::new(10), 8)))
            .collect();
        let roots = public_keys.iter().map(|keys| keys.root()).collect();
        let roots = Arc::new(AxEpochRoots::new(CLUSTER, Slot::new(10), 8, roots));
        let keys = AxEpochKeys::new(roots);
        for (v, public_keys) in public_keys.into_iter().enumerate() {
            keys.insert(ValidatorIndex::new(v as u64), public_keys)
                .unwrap();
        }
        let signer = signers.into_iter().nth(1).unwrap();
        (keys, signer)
    }

    #[test]
    fn verify_with_proof() {
        let (keys, signer) = epoch_keys_for_proofs();
        let v = ValidatorIndex::new(1);
        let slot = Slot::new(13);
        let message = AxMessage::NotarVote([4; 32]);
        let sig = signer.sign(slot, message).unwrap();
        let proof = keys.slot_keys_proof(v, slot).unwrap();
        let roots = keys.roots();
        assert_eq!(
            sig.verify_with_proof(roots, &proof, v, slot, message),
            Ok(())
        );

        // the signature does not verify for another message, slot or signer
        let other = AxMessage::NotarVote([5; 32]);
        let invalid = Err(AxSignatureError::InvalidSignature);
        let unknown = Err(AxSignatureError::UnknownPublicKeys);
        assert_eq!(
            sig.verify_with_proof(roots, &proof, v, slot, other),
            invalid
        );
        let next = slot.next();
        assert_eq!(
            sig.verify_with_proof(roots, &proof, v, next, message),
            unknown
        );
        let v0 = ValidatorIndex::new(0);
        assert_eq!(
            sig.verify_with_proof(roots, &proof, v0, slot, message),
            unknown
        );
        let v9 = ValidatorIndex::new(9);
        assert_eq!(
            sig.verify_with_proof(roots, &proof, v9, slot, message),
            unknown
        );
        // nor for slots outside the epoch
        for outside in [Slot::new(9), Slot::new(18), Slot::new(u64::MAX)] {
            assert_eq!(
                sig.verify_with_proof(roots, &proof, v, outside, message),
                unknown
            );
        }
        assert!(keys.slot_keys_proof(v, Slot::new(9)).is_none());
        assert!(keys.slot_keys_proof(v, Slot::new(18)).is_none());
    }

    #[test]
    fn keys_are_received_slot_by_slot() {
        // a node that holds all keys serves them slot by slot to one that holds none
        let (all, signer) = epoch_keys_for_proofs();
        let fresh = AxEpochKeys::new(Arc::new(all.roots().clone()));
        let shared = fresh.clone();
        let v = ValidatorIndex::new(1);
        assert_eq!(fresh.missing_slots(v, 3), [10, 11, 12].map(Slot::new));
        let sig = signer.sign(Slot::new(12), AxMessage::SkipVote).unwrap();
        assert_eq!(
            sig.verify(&fresh, v, Slot::new(12), AxMessage::SkipVote),
            UNKNOWN
        );

        // a proof only counts for its own validator and slot
        let proof = all.slot_keys_proof(v, Slot::new(12)).unwrap();
        let mismatch = Err(AxKeysError::RootMismatch);
        assert_eq!(fresh.insert_slot(v, Slot::new(13), &proof), mismatch);
        assert_eq!(
            fresh.insert_slot(ValidatorIndex::new(2), Slot::new(12), &proof),
            mismatch
        );
        assert_eq!(
            fresh.insert_slot(v, Slot::new(18), &proof),
            Err(AxKeysError::WrongNumberOfSlots)
        );
        assert_eq!(
            fresh.insert_slot(ValidatorIndex::new(3), Slot::new(12), &proof),
            Err(AxKeysError::UnknownValidator)
        );

        // one slot's keys verify that slot's signatures, before the others arrive
        fresh.insert_slot(v, Slot::new(12), &proof).unwrap();
        assert_eq!(
            sig.verify(&fresh, v, Slot::new(12), AxMessage::SkipVote),
            Ok(())
        );
        let other = signer.sign(Slot::new(13), AxMessage::SkipVote).unwrap();
        assert_eq!(
            other.verify(&fresh, v, Slot::new(13), AxMessage::SkipVote),
            UNKNOWN
        );
        assert!(!fresh.has_public_keys(v));
        assert_eq!(fresh.missing_slots(v, 3), [10, 11, 13].map(Slot::new));

        // all slots make the keys complete, and the node can serve them in turn
        for slot in all
            .missing_slots(v, 8)
            .into_iter()
            .chain((10..18).map(Slot::new))
        {
            let proof = all.slot_keys_proof(v, slot).unwrap();
            fresh.insert_slot(v, slot, &proof).unwrap();
        }
        assert!(fresh.has_public_keys(v) && fresh.missing_slots(v, 8).is_empty());
        assert_eq!(
            other.verify(&fresh, v, Slot::new(13), AxMessage::SkipVote),
            Ok(())
        );
        assert_eq!(
            fresh.slot_keys_proof(v, Slot::new(15)),
            all.slot_keys_proof(v, Slot::new(15))
        );
        // and a clone made before shares what was received
        assert!(shared.has_public_keys(v));
    }

    #[test]
    fn verify_with_tampered_proof() {
        let (keys, signer) = epoch_keys_for_proofs();
        let v = ValidatorIndex::new(1);
        let slot = Slot::new(13);
        let message = AxMessage::SkipVote;
        let sig = signer.sign(slot, message).unwrap();
        let proof = keys.slot_keys_proof(v, slot).unwrap();
        let roots = keys.roots();
        let unknown = Err(AxSignatureError::UnknownPublicKeys);

        let mut tampered = proof.clone();
        tampered.path[0] = Hash::random_for_test();
        assert_eq!(
            sig.verify_with_proof(roots, &tampered, v, slot, message),
            unknown
        );
        let mut truncated = proof.clone();
        truncated.path.pop();
        assert_eq!(
            sig.verify_with_proof(roots, &truncated, v, slot, message),
            unknown
        );
        let mut extended = proof.clone();
        extended.path.push(Hash::random_for_test());
        assert_eq!(
            sig.verify_with_proof(roots, &extended, v, slot, message),
            unknown
        );
        let mut other_keys = proof;
        other_keys.slot_keys[0] = [7; HASH_BYTES];
        assert_eq!(
            sig.verify_with_proof(roots, &other_keys, v, slot, message),
            unknown
        );
    }

    #[test]
    fn public_keys_of_no_slot_do_not_deserialize() {
        let keys = EpochPublicKeys { slots: Vec::new() };
        let bytes = wincode::serialize(&keys).unwrap();
        assert!(wincode::deserialize::<EpochPublicKeys>(&bytes).is_err());
        let keys = signer(0).epoch_public_keys(Slot::new(0), 2);
        let bytes = wincode::serialize(&keys).unwrap();
        let decoded: EpochPublicKeys = wincode::deserialize(&bytes).unwrap();
        assert_eq!(decoded.root(), keys.root());
    }

    /// Runs the request sequence of `signer_run` and `signer_refusals` in
    /// `proofs/src/Examples.antt` through the real signer, which has to pick the
    /// keys and refuse the requests that the AnTT model of [`AxSigner::sign`] does.
    #[test]
    fn matches_the_proved_model() {
        let signer = signer(0);
        let slot = Slot::new(1);
        let fallback = |n: u8| AxMessage::NotarFallbackVote([n; 32]);
        let requests = [
            (fallback(5), true),
            (fallback(6), true),
            (fallback(5), true),
            (fallback(7), true),
            (fallback(8), false),
            (AxMessage::SkipVote, true),
            (AxMessage::NotarVote([3; 32]), false),
            (AxMessage::FinalVote, true),
        ];
        for (message, signed) in requests {
            assert_eq!(signer.sign(slot, message).is_some(), signed, "{message:?}");
        }
        let used: Vec<(u8, [u8; 32])> = signer
            .state
            .lock()
            .keys
            .used
            .iter()
            .filter(|((s, _), _)| *s == slot)
            .map(|((_, index), hash)| (*index, *hash))
            .collect();
        let expected = [
            (1, [5; 32]),
            (2, [6; 32]),
            (3, [7; 32]),
            (9, [0; 32]),
            (12, [0; 32]),
        ];
        assert_eq!(used, expected);
    }

    #[test]
    fn notar_and_skip_vote_exclude_each_other() {
        let signer = signer(0);
        let notar = AxMessage::NotarVote([1; 32]);
        assert!(signer.sign(Slot::new(1), notar).is_some());
        assert_eq!(signer.sign(Slot::new(1), AxMessage::SkipVote), None);
        // signing the same notarization vote again still works
        assert!(signer.sign(Slot::new(1), notar).is_some());

        assert!(signer.sign(Slot::new(2), AxMessage::SkipVote).is_some());
        assert_eq!(signer.sign(Slot::new(2), notar), None);
        // fallback votes are not affected
        assert!(
            signer
                .sign(Slot::new(2), AxMessage::NotarFallbackVote([1; 32]))
                .is_some()
        );
        assert!(
            signer
                .sign(Slot::new(1), AxMessage::SkipFallbackVote)
                .is_some()
        );
    }
}
