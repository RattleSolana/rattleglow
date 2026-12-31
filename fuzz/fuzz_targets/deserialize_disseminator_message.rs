// Copyright (c) Rattleglow contributors
// SPDX-License-Identifier: Apache-2.0

#![no_main]

use alpenglow::disseminator::DisseminatorPacket;
use libfuzzer_sys::fuzz_target;

// Shreds and block commitments arrive in packets on the same port from anyone.
// Deserializing arbitrary bytes must never panic.
fuzz_target!(|data: &[u8]| {
    let _res = alpenglow::network::deserialize::<DisseminatorPacket>(data);
});
