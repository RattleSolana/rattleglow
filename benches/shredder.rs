// Copyright (c) Anza Technology, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Benchmarks of shredding and deshredding slices.

#![expect(clippy::unwrap_used, reason = "benchmarks panic on setup failure")]

use alpenglow::shredder::{
    AontShredder, CodingOnlyShredder, DATA_SHREDS, PetsShredder, RegularShredder, Shredder,
    TOTAL_SHREDS, ValidatedShred,
};
use alpenglow::types::Slice;
use alpenglow::types::slice::create_slice_with_invalid_txs;
use divan::counter::BytesCount;

fn main() {
    divan::main();
}

#[divan::bench(types = [RegularShredder, CodingOnlyShredder, PetsShredder, AontShredder])]
fn shred<S: Shredder>(bencher: divan::Bencher) {
    let size = S::MAX_DATA_SIZE;

    bencher
        .counter(BytesCount::new(size))
        .with_inputs(|| {
            let slice = create_slice_with_invalid_txs(size);
            let shredder = S::default();
            (shredder, slice)
        })
        .bench_values(|(mut shredder, slice): (S, Slice)| {
            let _ = shredder.shred(&slice).unwrap();
        });
}

#[divan::bench(types = [RegularShredder, CodingOnlyShredder, PetsShredder, AontShredder])]
fn deshred<S: Shredder>(bencher: divan::Bencher) {
    let size = S::MAX_DATA_SIZE;

    bencher
        .counter(BytesCount::new(size))
        .with_inputs(|| {
            let slice = create_slice_with_invalid_txs(size);
            let mut shredder = S::default();
            let mut shreds = shredder.shred(&slice).unwrap().map(Some);
            // need at least DATA_SHREDS to reconstruct and want to include as many coding shreds as possible which should be at the end of the array
            // so mark the first TOTAL_SHREDS - DATA_SHREDS as None
            for shred in shreds.iter_mut().take(TOTAL_SHREDS - DATA_SHREDS) {
                *shred = None;
            }
            (shredder, shreds)
        })
        .bench_values(
            |(mut shredder, mut shreds): (S, [Option<ValidatedShred>; TOTAL_SHREDS])| {
                let _ = shredder.deshred(&mut shreds).unwrap();
            },
        );
}
