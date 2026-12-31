# Conformance test vectors

`quantumglow-v1.json` holds what another implementation of Quantumglow must reproduce byte
for byte to interoperate with this one. `src/vectors.rs` computes every value from fixed
seeds, and its test fails if the file and the code ever disagree. After an intended change,
run `just vectors` to write the file again, and say in the commit what changed.

All byte strings are lowercase hex. "Bytes counting up from `x`" means `x, x+1, …` modulo
256. Every encoding is [wincode](https://docs.rs/wincode)'s default, the one the node sends
on the wire.

## `wots`

WOTS-TS one-time signatures (`crypto::wots`; Section 5.2 of the white paper). Each case gives
a 32-byte `seed`, a 28-byte `key_id` and a 32-byte `message`, and expects:

- `public_key`: `wots::public_key(seed, key_id)`, 24 bytes;
- `signature`: `wots::sign(seed, key_id, message)`, encoded: randomness, counter, then one
  24-byte value per chain;
- `preimage` and `commitment`: the key's preimage and its commitment.

Signing is deterministic: its randomness is derived from the seed, the key and the message.

## `ax`

Ax keys and signatures (`crypto::ax`; Section 5.2). A signer with `seed`, the cluster tag of
`cluster_id` and index `validator` derives the public keys of an epoch of `epoch_slots`
slots from `epoch_first_slot`, with Merkle root `epoch_root`. Each entry of `signatures` is
its signature, encoded, of one message in one slot: `NotarVote`, `NotarFallbackVote`,
`NotarApproval` and `NotarFallbackApproval` sign `hash_signed`, the others sign nothing but
their kind. Each uses a different one-time key, so all of them can be signed by one signer.

## `messages`

Votes and approvals as `ConsensusMessage`s on the wire, signed by the Ax signer with `seed`,
`cluster_id` and index `validator`, for block `block_hash`:

| Name | Message |
|---|---|
| `notar_vote` | notarization vote in slot 9 |
| `notar_fallback_vote` | notar-fallback vote in slot 10 |
| `skip_vote` | skip vote in slot 11 |
| `skip_fallback_vote` | skip-fallback vote in slot 11 |
| `final_vote` | finalization vote in slot 12 |
| `notar_approval` | notarization approval in slot 13 |
| `skip_approval` | skip approval in slot 14 |

## `relay`

Relay keys (`crypto::relay`; Sections 5.3 and 5.7, D11). Two validators, 0 and 1, have the
Ed25519 identity seeds `identity_seeds`, and so the ML-KEM-768 encapsulation keys
`relay_public_keys`. Expected:

- `first_handshake_0_to_1`: the first handshake validator 0 sends validator 1, encoded;
- `tag_0_to_1`: once the exchange completes, the tag validator 0 puts on `message` sent to
  validator 1.

Both are deterministic: the encapsulation randomness is derived from the identity key.
