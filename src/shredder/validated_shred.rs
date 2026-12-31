// Copyright (c) Anza Technology, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Defines the [`ValidatedShred`] type.

use crate::crypto::merkle::SliceRoot;
use crate::shredder::{Shred, ShredPayload, SliceKey};

/// A [`Shred`] together with the slice root its Merkle proof gives.
///
/// Shreds carry no signature (white paper v1.2, Definition 51), so a shred on its own proves
/// nothing about who made it: any shred's proof gives some root. What is known is only that
/// the shred is part of the slice with that root. Received shreds are authenticated hop by
/// hop instead, and a slice is put together from the shreds that agree on its predominant
/// [`SliceKey`], see [`crate::shredder::Shredder::deshred`].
///
/// The slice's Merkle root is derived and cached at construction time,
/// so calling [`ValidatedShred::slice_root`] doesn't re-calculate it.
#[derive(Clone, Debug)]
pub struct ValidatedShred {
    shred: Shred,
    slice_root: SliceRoot,
}

impl ValidatedShred {
    /// Derives the shred's slice root from its Merkle proof and wraps it.
    #[hotpath::measure]
    #[must_use]
    pub fn new(shred: Shred) -> Self {
        let slice_root = shred.slice_root();
        Self { shred, slice_root }
    }

    /// Creates a new [`ValidatedShred`] when the inner [`Shred`] does not need to be verified.
    ///
    /// Used only by the parent module to wrap shreds that are already known to be valid.
    /// The caller must pass the slice's Merkle root, which avoids re-deriving it from the shred's proof.
    pub(super) fn new_validated(shred: Shred, slice_root: SliceRoot) -> Self {
        debug_assert_eq!(shred.slice_root(), slice_root);
        Self { shred, slice_root }
    }

    /// Returns the [`SliceKey`] of this shred: its slice header and Merkle root.
    ///
    /// Uses the cached Merkle root, so it does not re-derive it from the proof.
    #[must_use]
    pub fn key(&self) -> SliceKey {
        SliceKey::new(&self.shred.payload().header, &self.slice_root)
    }

    /// Returns the cached Merkle root of the slice this shred belongs to.
    ///
    /// Unlike [`Shred::slice_root`], this does not re-derive the root from the proof.
    #[must_use]
    pub fn slice_root(&self) -> &SliceRoot {
        &self.slice_root
    }

    /// References the payload contained in the inner [`Shred`].
    #[must_use]
    pub fn payload(&self) -> &ShredPayload {
        self.shred.payload()
    }

    /// Returns `true` iff the inner [`Shred`] is a data shred.
    #[must_use]
    pub fn is_data(&self) -> bool {
        self.shred.is_data()
    }

    /// Returns `true` iff the inner [`Shred`] is a coding shred.
    #[must_use]
    pub fn is_coding(&self) -> bool {
        self.shred.is_coding()
    }

    /// Borrows the inner [`Shred`].
    #[must_use]
    pub fn as_shred(&self) -> &Shred {
        &self.shred
    }

    /// Get access to the inner [`Shred`] consuming self.
    pub fn into_shred(self) -> Shred {
        self.shred
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shredder::{RegularShredder, Shredder};
    use crate::types::SliceIndex;
    use crate::types::slice::create_slice_with_invalid_txs;

    fn create_random_shred() -> Shred {
        let mut shredder = RegularShredder::default();
        let slice = create_slice_with_invalid_txs(RegularShredder::MAX_DATA_SIZE);
        let shreds = shredder.shred(&slice).unwrap();
        shreds[shreds.len() - 1].clone().into_shred()
    }

    #[test]
    fn root_from_proof() {
        let shred = create_random_shred();
        let root = shred.slice_root();
        let validated = ValidatedShred::new(shred);
        assert_eq!(validated.slice_root(), &root);
    }

    #[test]
    fn key_binds_header_and_root() {
        let shred = create_random_shred();
        let key = ValidatedShred::new(shred.clone()).key();

        // another slot
        let mut tampered = shred.clone();
        tampered.payload_mut().header.slot = tampered.payload().header.slot.next();
        assert_ne!(ValidatedShred::new(tampered).key(), key);

        // another slice
        let mut tampered = shred.clone();
        let index = tampered.payload().header.slice_index.inner();
        tampered.payload_mut().header.slice_index = SliceIndex::new_for_test(index + 1);
        assert_ne!(ValidatedShred::new(tampered).key(), key);

        // another last-slice flag
        let mut tampered = shred.clone();
        tampered.payload_mut().header.is_last = !tampered.payload().header.is_last;
        assert_ne!(ValidatedShred::new(tampered).key(), key);

        // other data, so another root
        let mut tampered = shred;
        tampered.payload_mut().data[0] ^= 1;
        assert_ne!(ValidatedShred::new(tampered).key(), key);
    }
}
