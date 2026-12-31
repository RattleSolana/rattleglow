// Copyright (c) Anza Technology, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Defines the [`Stake`] type.

use std::fmt::Display;
use std::iter::Sum;
use std::ops::{Add, AddAssign, Sub, SubAssign};

use serde::{Deserialize, Serialize};
use wincode::{SchemaRead, SchemaWrite};

/// Validator stake type.
///
/// Sums of stake panic on overflow. Every sum adds up the stakes of distinct validators,
/// and [`EpochInfo::new`](crate::consensus::EpochInfo::new) checks that the stakes of all
/// validators sum to a `u64`.
#[repr(transparent)]
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    SchemaRead,
    SchemaWrite,
    Serialize,
    Deserialize,
)]
#[serde(transparent)]
pub struct Stake(u64);

impl Stake {
    /// Creates a new stake value.
    pub fn new(stake: u64) -> Self {
        Self(stake)
    }

    /// Returns the inner `u64`.
    pub fn inner(self) -> u64 {
        self.0
    }

    /// Divides self by `divisor`, rounding up.
    pub fn div_ceil(self, divisor: u64) -> Self {
        Self(self.0.div_ceil(divisor))
    }

    /// Checked addition. Returns `None` on overflow.
    pub fn checked_add(self, rhs: Self) -> Option<Self> {
        self.0.checked_add(rhs.0).map(Self)
    }
}

/// Message of the panic when a sum of stake overflows, which [`Stake`]'s docs rule out.
const SUM_OVERFLOW: &str = "sums of distinct validators' stake fit in u64";

impl Add for Stake {
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        self.checked_add(rhs).expect(SUM_OVERFLOW)
    }
}

impl AddAssign for Stake {
    fn add_assign(&mut self, rhs: Self) {
        *self = *self + rhs;
    }
}

impl Sum for Stake {
    fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(Self::default(), Add::add)
    }
}

impl Sub for Stake {
    type Output = Self;

    /// Subtracts stake that is part of `self`.
    ///
    /// # Panics
    ///
    /// Panics if `rhs` is greater than `self`.
    fn sub(self, rhs: Self) -> Self {
        Self(
            self.0
                .checked_sub(rhs.0)
                .expect("subtracted stake is part of the total"),
        )
    }
}

impl SubAssign for Stake {
    fn sub_assign(&mut self, rhs: Self) {
        *self = *self - rhs;
    }
}

impl Display for Stake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
