// Copyright (c) Rattleglow contributors
// SPDX-License-Identifier: Apache-2.0

//! Defines the [`SignerSet`] type, the set of validators behind a local certificate.
//!
//! Quantumglow uses no aggregate signatures. A certificate is not a network message,
//! but an event a node records once it holds enough individually signed votes or
//! approvals (white paper v1.2, Section 5.4). What remains of the aggregate signature
//! is the set of validators that signed, which this type stores.

use std::collections::BTreeSet;

use thiserror::Error;

use crate::ValidatorIndex;

/// Different errors returned from [`SignerSet::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub(crate) enum SignerSetError {
    /// No signers were given.
    #[error("no signers given")]
    Empty,
    /// A signer is not among the validators.
    #[error("signer index out of bounds")]
    IndexOutOfBounds,
    /// A signer was given more than once.
    #[error("duplicate signer")]
    DuplicateIndex,
}

/// Non-empty set of distinct validators, out of a fixed number of validators.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SignerSet {
    signers: BTreeSet<ValidatorIndex>,
}

impl SignerSet {
    /// Creates the set of the given signers, out of `num_validators` validators.
    ///
    /// # Errors
    ///
    /// - [`SignerSetError::Empty`] if `signers` is empty.
    /// - [`SignerSetError::IndexOutOfBounds`] if a signer is not below `num_validators`.
    /// - [`SignerSetError::DuplicateIndex`] if a signer is given more than once.
    pub(crate) fn try_new(
        signers: impl IntoIterator<Item = ValidatorIndex>,
        num_validators: usize,
    ) -> Result<Self, SignerSetError> {
        let mut set = BTreeSet::new();
        for signer in signers {
            if signer.as_usize() >= num_validators {
                return Err(SignerSetError::IndexOutOfBounds);
            }
            if !set.insert(signer) {
                return Err(SignerSetError::DuplicateIndex);
            }
        }
        if set.is_empty() {
            return Err(SignerSetError::Empty);
        }
        Ok(Self { signers: set })
    }

    /// Returns `true` iff the validator is in the set.
    #[must_use]
    pub(crate) fn is_signer(&self, validator: ValidatorIndex) -> bool {
        self.signers.contains(&validator)
    }

    /// Iterates over the validators in the set, in increasing order.
    #[cfg(test)]
    pub(crate) fn signers(&self) -> impl Iterator<Item = ValidatorIndex> + '_ {
        self.signers.iter().copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_malformed_sets() {
        let v = ValidatorIndex::new;
        assert_eq!(SignerSet::try_new([], 3), Err(SignerSetError::Empty));
        assert_eq!(
            SignerSet::try_new([v(3)], 3),
            Err(SignerSetError::IndexOutOfBounds)
        );
        assert_eq!(
            SignerSet::try_new([v(1), v(1)], 3),
            Err(SignerSetError::DuplicateIndex)
        );
        let set = SignerSet::try_new([v(2), v(0)], 3).unwrap();
        assert!(set.is_signer(v(0)) && !set.is_signer(v(1)));
        assert_eq!(set.signers().collect::<Vec<_>>(), vec![v(0), v(2)]);
    }
}
