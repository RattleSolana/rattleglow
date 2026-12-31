// Copyright (c) Rattleglow contributors
// SPDX-License-Identifier: Apache-2.0

//! Symmetric authentication between relays and receivers (white paper v1.2, Sections 5.3
//! and 5.7).
//!
//! Quantumglow drops the leader's signature from shreds. Instead, every hop of block
//! dissemination is authenticated with a key that the sender and the receiver share, so a
//! node only accepts a shred or block commitment from the validator that is supposed to
//! send it: the leader, or the relay sampled for its position.
//! A hop carries an HMAC-SHA256 tag over the sender, the receiver and the message.
//!
//! A pair's key combines two key exchanges:
//! - static Diffie-Hellman over the Montgomery form of the validators' Ed25519 identity keys
//!   (X25519), which needs no interaction, and
//! - ML-KEM-768 (FIPS 203), which Section 5.7 suggests for authenticated channels. Each
//!   validator publishes an encapsulation key, its [`RelayPublicKey`], and each validator of
//!   a pair encapsulates a secret to the other and sends it the ciphertext in a
//!   [`RelayHandshake`].
//!
//! The key is a hash of the X25519 secret and both encapsulated secrets. Only the two
//! validators can know both encapsulated secrets, as each one was encapsulated by one of
//! them to the other's key, so the key stays secret as long as X25519 or ML-KEM does.
//!
//! Handshakes are authenticated by key confirmation, as in KEM-based authenticated key
//! exchange (KEMTLS): a validator only takes a key once the peer has shown, with a MAC
//! under that very key in its handshake, that it holds it. Computing the key takes the
//! secret this validator encapsulated to the peer, which only the peer can decapsulate, so
//! the confirmation authenticates the peer as long as ML-KEM is secure, even to an adversary
//! that breaks X25519. A post-quantum signature would do the same, but neither ML-DSA-44
//! (2,420 B) nor Falcon-512 (666 B) next to the ciphertext fits one packet. A forged
//! handshake therefore never changes a validator's keys; it can at most make it answer, and
//! answers are rate-limited. Handshakes also carry a tag under the X25519 secret, which
//! drops forgeries by classical adversaries before any decapsulation. See D11 in
//! `DECISIONS.md`.
//!
//! The exchange takes three handshakes when nothing is lost. Validator A sends its
//! ciphertext; B answers with its own and a confirmation under the key that A's ciphertext
//! gives, which A checks and takes; A answers with its confirmation, which B checks and
//! takes, and B's last answer shows A that B holds the key.
//!
//! Each validator encapsulates deterministically, with randomness derived from its identity
//! key, so it sends the very same ciphertext again after a restart, and its pairs' keys stay
//! the same. Once a validator holds a pair's key it never replaces it. A validator sends its
//! handshake to each validator that has not shown that it holds the pair's key, every
//! [`HANDSHAKE_RETRY`], and answers every handshake that is not an answer itself, or that
//! gave it the key.

use std::sync::Arc;
use std::time::Duration;

use curve25519_dalek::edwards::CompressedEdwardsY;
use hmac::{Hmac, KeyInit, Mac};
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem768};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use tokio::time::Instant;
use wincode::{SchemaRead, SchemaWrite};

use crate::crypto::signature::{PublicKey, SecretKey};
use crate::{ValidatorIndex, ValidatorInfo};

/// Number of bytes in a [`RelayTag`].
pub const TAG_LEN: usize = 32;

/// Number of bytes in a [`RelayPublicKey`], an ML-KEM-768 encapsulation key.
pub const RELAY_PUBLIC_KEY_BYTES: usize = 1184;

/// Number of bytes in an ML-KEM-768 ciphertext, as a [`RelayHandshake`] carries it.
pub const CIPHERTEXT_BYTES: usize = 1088;

/// Time between two handshakes to a validator that has not shown it holds the pair's key.
pub const HANDSHAKE_RETRY: Duration = Duration::from_secs(1);

/// Least time between two answers to handshakes from the same validator.
///
/// Bounds the traffic that replayed handshakes can make a validator send.
const ANSWER_INTERVAL: Duration = Duration::from_millis(100);

/// Authentication tag of one hop: HMAC-SHA256 under the pair's key.
pub type RelayTag = [u8; TAG_LEN];

/// Domain separator for deriving pairwise keys.
const KEY_DOMAIN: &[u8] = b"quantumglow relay key v2";

/// Domain separator for the secret of a pair's X25519 exchange.
const X25519_DOMAIN: &[u8] = b"quantumglow relay x25519 v1";

/// Domain separator for the tags of handshakes.
const HANDSHAKE_DOMAIN: &[u8] = b"quantumglow relay handshake v2";

/// Domain separator for key confirmations in handshakes.
const CONFIRM_DOMAIN: &[u8] = b"quantumglow relay confirm v1";

/// Domain separator for the seed of a validator's ML-KEM key pair.
const KEM_SEED_DOMAIN: &[u8] = b"quantumglow relay kem seed v1";

/// Domain separator for the randomness of encapsulations.
const ENCAPSULATION_DOMAIN: &[u8] = b"quantumglow relay encapsulation v1";

/// A validator's relay public key: an ML-KEM-768 encapsulation key.
///
/// It is derived from the validator's identity key, see [`RelayPublicKey::of`], and
/// published with its [`ValidatorInfo`].
#[derive(Clone, PartialEq, Eq)]
pub struct RelayPublicKey(Arc<[u8; RELAY_PUBLIC_KEY_BYTES]>);

impl RelayPublicKey {
    /// Derives the relay public key of the validator with identity key `sk`.
    #[must_use]
    pub fn of(sk: &SecretKey) -> Self {
        let mut bytes = [0; RELAY_PUBLIC_KEY_BYTES];
        bytes.copy_from_slice(&decapsulation_key(sk).encapsulation_key().to_bytes());
        Self(Arc::new(bytes))
    }

    /// Returns a valid relay public key whose secret no one keeps.
    ///
    /// For validators whose identity keys are dropped, as in simulations and tests: their
    /// relay keys never take part in a key exchange, so one key, derived once, serves them
    /// all. Deriving an ML-KEM key for each of thousands of validators takes a while.
    #[cfg(any(test, feature = "test-utils", feature = "simulations"))]
    pub(crate) fn unused() -> Self {
        static KEY: std::sync::OnceLock<RelayPublicKey> = std::sync::OnceLock::new();
        KEY.get_or_init(|| Self::of(&SecretKey::new(&mut rand::rng())))
            .clone()
    }

    /// Wraps the encoding of an encapsulation key, which may not be valid.
    #[must_use]
    pub fn from_bytes(bytes: [u8; RELAY_PUBLIC_KEY_BYTES]) -> Self {
        Self(Arc::new(bytes))
    }

    /// Returns the encoding of the encapsulation key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; RELAY_PUBLIC_KEY_BYTES] {
        &self.0
    }

    /// Decodes the encapsulation key, or returns `None` if it is not a valid one.
    fn decode(&self) -> Option<EncapsulationKey<MlKem768>> {
        let array = self.0.as_slice().try_into().ok()?;
        EncapsulationKey::new(&array).ok()
    }
}

impl std::fmt::Debug for RelayPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // NOTE: The key is long, so only its start is printed.
        write!(f, "RelayPublicKey(")?;
        for byte in &self.0[..8] {
            write!(f, "{byte:02x}")?;
        }
        write!(f, "..)")
    }
}

impl Serialize for RelayPublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let hex: String = self.0.iter().map(|byte| format!("{byte:02x}")).collect();
        serializer.serialize_str(&hex)
    }
}

impl<'de> Deserialize<'de> for RelayPublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let hex = String::deserialize(deserializer)?;
        let invalid = || serde::de::Error::custom("relay public key is not 1184 bytes in hex");
        if hex.len() != 2 * RELAY_PUBLIC_KEY_BYTES {
            return Err(invalid());
        }
        let mut bytes = [0; RELAY_PUBLIC_KEY_BYTES];
        let (pairs, _) = hex.as_bytes().as_chunks::<2>();
        for (byte, pair) in bytes.iter_mut().zip(pairs) {
            let pair = std::str::from_utf8(pair).map_err(|_| invalid())?;
            *byte = u8::from_str_radix(pair, 16).map_err(|_| invalid())?;
        }
        Ok(Self::from_bytes(bytes))
    }
}

/// One validator's half of the key exchange with another: its ML-KEM ciphertext, and a
/// confirmation that it holds the pair's key.
///
/// Only the confirmation makes the receiver take a key, and only the sender can compute it,
/// see the [module documentation](self). The tag, under the pair's X25519 secret, only
/// drops forgeries early.
#[derive(Clone, SchemaRead, SchemaWrite)]
pub struct RelayHandshake {
    /// The validator that encapsulated the secret.
    pub sender: ValidatorIndex,
    /// The validator the secret is encapsulated to.
    pub receiver: ValidatorIndex,
    /// The ciphertext, under the receiver's [`RelayPublicKey`].
    pub ciphertext: [u8; CIPHERTEXT_BYTES],
    /// Whether the sender holds the pair's key, confirmed by the receiver.
    pub has_key: bool,
    /// Whether this handshake answers one from the receiver.
    pub answer: bool,
    /// MAC under the pair's key, as the sender computes it from the latest ciphertext it
    /// received from the receiver, over the fields above; `None` before it received one.
    pub confirm: Option<RelayTag>,
    /// HMAC-SHA256 over all of the above, under the pair's X25519 secret.
    pub tag: RelayTag,
}

impl std::fmt::Debug for RelayHandshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayHandshake")
            .field("sender", &self.sender)
            .field("receiver", &self.receiver)
            .field("has_key", &self.has_key)
            .field("answer", &self.answer)
            .finish_non_exhaustive()
    }
}

/// What a validator fixes about another one when it starts.
struct Peer {
    /// Where the peer receives disseminator packets, and so handshakes.
    address: std::net::SocketAddr,
    /// Secret of the pair's X25519 exchange.
    classical: [u8; 32],
    /// Ciphertext this validator encapsulated to the peer.
    ciphertext: Box<[u8; CIPHERTEXT_BYTES]>,
    /// Secret in that ciphertext.
    secret: [u8; 32],
}

/// What a validator learns about another one from its handshakes.
#[derive(Clone, Default)]
struct PeerState {
    /// The pair's key, once the peer confirmed it; never replaced afterwards.
    key: Option<[u8; 32]>,
    /// The key the latest ciphertext from the peer gives, unconfirmed, with the digest of
    /// that ciphertext.
    ///
    /// Only used to confirm the key to the peer, and to skip decapsulating a repeated
    /// ciphertext.
    candidate: Option<([u8; 32], [u8; 32])>,
    /// Whether the peer showed that it holds the key too.
    confirmed: bool,
    /// When this validator last answered a handshake of the peer.
    last_answer: Option<Instant>,
}

/// Keys this validator shares with every validator of the epoch.
pub struct RelayKeys {
    /// Index of this validator.
    own: ValidatorIndex,
    /// This validator's ML-KEM decapsulation key.
    decapsulation: DecapsulationKey<MlKem768>,
    /// What this validator fixes about each validator, by index.
    ///
    /// `None` for a validator whose public keys do not give a usable shared secret,
    /// as for a low-order X25519 point or an invalid ML-KEM key. Nothing it sends is
    /// accepted, and nothing is sent to it.
    peers: Vec<Option<Peer>>,
    /// What this validator learned from each validator's handshakes, by index.
    state: RwLock<Vec<PeerState>>,
    /// When to send the next round of handshakes, if any is due.
    next_round: Mutex<Option<Instant>>,
}

impl std::fmt::Debug for RelayKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // NOTE: The keys are secret and never printed.
        f.debug_struct("RelayKeys")
            .field("own", &self.own)
            .field("peers", &self.peers.len())
            .finish_non_exhaustive()
    }
}

impl RelayKeys {
    /// Starts the key exchanges of validator `own`, holding `sk`, with each of `validators`.
    ///
    /// No key is shared with another validator until its handshake arrives, see
    /// [`RelayKeys::handle_handshake`]; only the key with itself is ready at once.
    /// `validators` must be ordered by index, as in the epoch's validator list.
    #[must_use]
    pub fn new(own: ValidatorIndex, sk: &SecretKey, validators: &[ValidatorInfo]) -> Self {
        let scalar = secret_scalar(sk);
        let seed = encapsulation_seed(sk);
        let peers = validators
            .iter()
            .enumerate()
            .map(|(i, v)| {
                debug_assert_eq!(v.id.as_usize(), i, "validators are ordered by index");
                peer(&scalar, &seed, own, v)
            })
            .collect();
        let keys = Self {
            own,
            decapsulation: decapsulation_key(sk),
            peers,
            state: RwLock::new(vec![PeerState::default(); validators.len()]),
            next_round: Mutex::new(Some(Instant::now())),
        };
        // a validator is its own peer too, as a leader can be a relay of its own block
        if let Some(Some(peer)) = keys.peers.get(own.as_usize()) {
            let key = keys.pair_key(own, peer, &peer.ciphertext);
            let mut state = keys.state.write();
            state[own.as_usize()].key = Some(key);
            state[own.as_usize()].confirmed = true;
        }
        keys
    }

    /// Completes all key exchanges of a local cluster at once, for which all identity keys
    /// are known.
    ///
    /// Gives the keys the validators would agree on with handshakes over the network.
    /// `sks` and `validators` must be ordered by index.
    #[must_use]
    pub fn local_cluster(sks: &[SecretKey], validators: &[ValidatorInfo]) -> Vec<Self> {
        let keys: Vec<_> = sks
            .iter()
            .enumerate()
            .map(|(i, sk)| Self::new(ValidatorIndex::new(i as u64), sk, validators))
            .collect();
        let now = Instant::now();
        for sender in &keys {
            for receiver in &keys {
                let mut queue: Vec<_> = sender.handshake(receiver.own).into_iter().collect();
                while let Some(handshake) = queue.pop() {
                    let to = &keys[handshake.receiver.as_usize()];
                    queue.extend(to.handle_handshake(&handshake, now).map(|(_, h)| h));
                }
            }
        }
        for keys in &keys {
            for state in keys.state.write().iter_mut() {
                state.confirmed = state.key.is_some();
                state.last_answer = None;
            }
            *keys.next_round.lock() = None;
        }
        keys
    }

    /// Returns the index of the validator these keys belong to.
    #[must_use]
    pub fn own(&self) -> ValidatorIndex {
        self.own
    }

    /// Returns whether this validator holds a key shared with `peer`.
    #[must_use]
    pub fn has_key(&self, peer: ValidatorIndex) -> bool {
        self.state
            .read()
            .get(peer.as_usize())
            .is_some_and(|state| state.key.is_some())
    }

    /// Computes the tag for sending `msg` from this validator to `receiver`.
    ///
    /// Returns `None` if no key is shared with `receiver`.
    #[must_use]
    pub fn tag_to(&self, receiver: ValidatorIndex, msg: &[u8]) -> Option<RelayTag> {
        let mac = self.mac(receiver, self.own, receiver, msg)?;
        Some(mac.finalize().into_bytes().into())
    }

    /// Checks that `tag` authenticates `msg` as sent from `sender` to this validator.
    ///
    /// A valid tag also shows that `sender` holds the pair's key, so no more handshakes are
    /// sent to it. The comparison takes constant time.
    #[must_use]
    pub fn verify_from(&self, sender: ValidatorIndex, msg: &[u8], tag: &RelayTag) -> bool {
        let valid = self
            .mac(sender, sender, self.own, msg)
            .is_some_and(|mac| mac.verify_slice(tag).is_ok());
        if valid && !self.state.read()[sender.as_usize()].confirmed {
            self.state.write()[sender.as_usize()].confirmed = true;
        }
        valid
    }

    /// Returns this validator's handshake to `receiver`, which starts an exchange.
    ///
    /// Returns `None` for itself, or if `receiver` has no usable public keys.
    #[must_use]
    pub fn handshake(&self, receiver: ValidatorIndex) -> Option<RelayHandshake> {
        self.handshake_to(receiver, false)
    }

    /// Returns this validator's handshake to `receiver`, as an answer or not.
    fn handshake_to(&self, receiver: ValidatorIndex, answer: bool) -> Option<RelayHandshake> {
        if receiver == self.own {
            return None;
        }
        let peer = self.peers.get(receiver.as_usize())?.as_ref()?;
        let state = self.state.read().get(receiver.as_usize())?.clone();
        let key = state.key;
        let confirming = key.or_else(|| state.candidate.map(|(_, key)| key));
        let has_key = key.is_some();
        let confirm = confirming
            .map(|key| confirm_tag(&key, self.own, receiver, &peer.ciphertext, has_key, answer));
        let tag = handshake_tag(
            peer,
            self.own,
            receiver,
            &peer.ciphertext,
            has_key,
            answer,
            confirm.as_ref(),
        );
        Some(RelayHandshake {
            sender: self.own,
            receiver,
            ciphertext: *peer.ciphertext,
            has_key,
            answer,
            confirm,
            tag,
        })
    }

    /// Takes in a handshake received at time `now`.
    ///
    /// Takes the pair's key if the handshake confirms it. Returns the answer to send and
    /// where to, if any. A handshake with an invalid tag, or meant for another validator, is
    /// ignored, and one with an invalid confirmation changes no key.
    #[must_use]
    pub fn handle_handshake(
        &self,
        handshake: &RelayHandshake,
        now: Instant,
    ) -> Option<(std::net::SocketAddr, RelayHandshake)> {
        let sender = handshake.sender;
        if handshake.receiver != self.own || sender == self.own {
            return None;
        }
        let peer = self.peers.get(sender.as_usize())?.as_ref()?;
        let tag = handshake_tag(
            peer,
            sender,
            self.own,
            &handshake.ciphertext,
            handshake.has_key,
            handshake.answer,
            handshake.confirm.as_ref(),
        );
        if !bool::from(tag.ct_eq(&handshake.tag)) {
            return None;
        }
        // PERF: A repeated ciphertext gives the same key, so it is not decapsulated again,
        // which keeps replayed handshakes cheap.
        let digest: [u8; 32] = Sha256::digest(handshake.ciphertext).into();
        let cached = self
            .state
            .read()
            .get(sender.as_usize())
            .and_then(|state| state.candidate)
            .filter(|(seen, _)| *seen == digest)
            .map(|(_, key)| key);
        let candidate =
            cached.unwrap_or_else(|| self.pair_key(sender, peer, &handshake.ciphertext));
        let confirmed = handshake.confirm.is_some_and(|confirm| {
            let expected = confirm_tag(
                &candidate,
                sender,
                self.own,
                &handshake.ciphertext,
                handshake.has_key,
                handshake.answer,
            );
            bool::from(expected.ct_eq(&confirm))
        });

        let mut states = self.state.write();
        let state = &mut states[sender.as_usize()];
        state.candidate = Some((digest, candidate));
        let mut learned = false;
        if confirmed {
            // NOTE: Keys are deterministic, so a confirmed key never differs from one held.
            if state.key.is_none() {
                state.key = Some(candidate);
                learned = true;
            }
            if handshake.has_key && state.key == Some(candidate) {
                state.confirmed = true;
            }
        }
        let answer = (!handshake.answer || learned)
            && state
                .last_answer
                .is_none_or(|last| now.saturating_duration_since(last) >= ANSWER_INTERVAL);
        if answer {
            state.last_answer = Some(now);
        }
        let pending = !state.confirmed;
        drop(states);
        if pending {
            // keep sending until the peer shows it holds the key
            self.next_round
                .lock()
                .get_or_insert(now.checked_add(HANDSHAKE_RETRY).unwrap_or(now));
        }
        if answer {
            Some((peer.address, self.handshake_to(sender, true)?))
        } else {
            None
        }
    }

    /// Returns when the next round of handshakes is due, or `None` if no handshake is.
    #[must_use]
    pub fn next_round(&self) -> Option<Instant> {
        *self.next_round.lock()
    }

    /// Returns the handshakes due at time `now`, each with where to send it.
    ///
    /// They go to every validator that has not shown it holds the pair's key. The next
    /// round is due [`HANDSHAKE_RETRY`] later, if any validator is left.
    #[must_use]
    pub fn due_handshakes(&self, now: Instant) -> Vec<(std::net::SocketAddr, RelayHandshake)> {
        let mut next_round = self.next_round.lock();
        if next_round.is_none_or(|due| due > now) {
            return Vec::new();
        }
        let unconfirmed: Vec<_> = {
            let state = self.state.read();
            (0..state.len())
                .filter(|i| !state[*i].confirmed)
                .map(|i| ValidatorIndex::new(i as u64))
                .collect()
        };
        let handshakes: Vec<_> = unconfirmed
            .into_iter()
            .filter_map(|v| {
                let handshake = self.handshake(v)?;
                let address = self.peers[v.as_usize()].as_ref()?.address;
                Some((address, handshake))
            })
            .collect();
        *next_round = if handshakes.is_empty() {
            None
        } else {
            Some(now.checked_add(HANDSHAKE_RETRY).unwrap_or(now))
        };
        handshakes
    }

    /// Derives the key shared with `peer`, from the ciphertext it encapsulated to this validator.
    fn pair_key(
        &self,
        peer_index: ValidatorIndex,
        peer: &Peer,
        received: &[u8; CIPHERTEXT_BYTES],
    ) -> [u8; 32] {
        let ciphertext = (*received).into();
        // NOTE: An invalid ciphertext decapsulates to a pseudorandom secret (implicit
        // rejection), which gives a key the peer does not hold.
        let received_secret: [u8; 32] = self.decapsulation.decapsulate(&ciphertext).into();
        let sent = (&*peer.ciphertext, &peer.secret);
        let received = (received, &received_secret);
        let (lo, hi, lo_to_hi, hi_to_lo) = if self.own <= peer_index {
            (self.own, peer_index, sent, received)
        } else {
            (peer_index, self.own, received, sent)
        };
        let mut hasher = Sha256::new();
        hasher.update(KEY_DOMAIN);
        hasher.update(lo.inner().to_le_bytes());
        hasher.update(hi.inner().to_le_bytes());
        hasher.update(peer.classical);
        for (ciphertext, secret) in [lo_to_hi, hi_to_lo] {
            hasher.update(ciphertext);
            hasher.update(secret);
        }
        hasher.finalize().into()
    }

    /// Starts the MAC of a message from `sender` to `receiver`, under the key shared with `peer`.
    fn mac(
        &self,
        peer: ValidatorIndex,
        sender: ValidatorIndex,
        receiver: ValidatorIndex,
        msg: &[u8],
    ) -> Option<Hmac<Sha256>> {
        let key = self.state.read().get(peer.as_usize())?.key?;
        let mut mac = Hmac::<Sha256>::new_from_slice(&key).expect("HMAC takes keys of any length");
        mac.update(&sender.inner().to_le_bytes());
        mac.update(&receiver.inner().to_le_bytes());
        mac.update(msg);
        Some(mac)
    }
}

/// Computes the tag of a handshake, under the pair's X25519 secret.
fn handshake_tag(
    peer: &Peer,
    sender: ValidatorIndex,
    receiver: ValidatorIndex,
    ciphertext: &[u8; CIPHERTEXT_BYTES],
    has_key: bool,
    answer: bool,
    confirm: Option<&RelayTag>,
) -> RelayTag {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(&peer.classical).expect("HMAC takes keys of any length");
    mac.update(HANDSHAKE_DOMAIN);
    mac.update(&sender.inner().to_le_bytes());
    mac.update(&receiver.inner().to_le_bytes());
    mac.update(ciphertext);
    mac.update(&[u8::from(has_key), u8::from(answer)]);
    match confirm {
        Some(confirm) => {
            mac.update(&[1]);
            mac.update(confirm);
        }
        None => mac.update(&[0]),
    }
    mac.finalize().into_bytes().into()
}

/// Computes the confirmation of a handshake, under the pair's key.
///
/// It covers the direction, so a validator's confirmation is no use reflected back to it.
fn confirm_tag(
    key: &[u8; 32],
    sender: ValidatorIndex,
    receiver: ValidatorIndex,
    ciphertext: &[u8; CIPHERTEXT_BYTES],
    has_key: bool,
    answer: bool,
) -> RelayTag {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes keys of any length");
    mac.update(CONFIRM_DOMAIN);
    mac.update(&sender.inner().to_le_bytes());
    mac.update(&receiver.inner().to_le_bytes());
    mac.update(ciphertext);
    mac.update(&[u8::from(has_key), u8::from(answer)]);
    mac.finalize().into_bytes().into()
}

/// Fixes what validator `own` needs about validator `v`: the X25519 secret, and the
/// ciphertext `own` encapsulates to `v`.
///
/// Returns `None` if `v`'s public keys give no usable secret.
fn peer(
    scalar: &[u8; 32],
    seed: &[u8; 32],
    own: ValidatorIndex,
    v: &ValidatorInfo,
) -> Option<Peer> {
    let classical = classical_secret(scalar, own, v.id, &v.pubkey)?;
    let encapsulation = v.relay_key.decode()?;
    let mut mac = Hmac::<Sha256>::new_from_slice(seed).expect("HMAC takes keys of any length");
    mac.update(ENCAPSULATION_DOMAIN);
    mac.update(&own.inner().to_le_bytes());
    mac.update(&v.id.inner().to_le_bytes());
    mac.update(v.relay_key.as_bytes());
    let randomness: [u8; 32] = mac.finalize().into_bytes().into();
    // NOTE: Encapsulating deterministically is safe as the randomness is a secret PRF output
    // that is only ever used for this receiver and encapsulation key, so a repeat only gives
    // the same ciphertext again.
    let (ciphertext, secret) = encapsulation.encapsulate_deterministic(&randomness.into());
    let mut bytes = Box::new([0; CIPHERTEXT_BYTES]);
    bytes.copy_from_slice(&ciphertext);
    Some(Peer {
        address: v.disseminator_address,
        classical,
        ciphertext: bytes,
        secret: secret.into(),
    })
}

/// Derives the ML-KEM decapsulation key of the validator with identity key `sk`.
///
/// NOTE: The seed is hashed from the identity key's secret seed, not from its scalar, so an
/// adversary that computes the scalar from the public key, as a quantum one could, still
/// does not learn it.
fn decapsulation_key(sk: &SecretKey) -> DecapsulationKey<MlKem768> {
    let mut hasher = Sha512::new();
    hasher.update(KEM_SEED_DOMAIN);
    hasher.update(sk.as_bytes());
    let seed: [u8; 64] = hasher.finalize().into();
    DecapsulationKey::from_seed(seed.into())
}

/// Derives the key of the PRF that gives the randomness of encapsulations.
fn encapsulation_seed(sk: &SecretKey) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(ENCAPSULATION_DOMAIN);
    hasher.update(sk.as_bytes());
    hasher.finalize().into()
}

/// Returns the X25519 scalar of an Ed25519 secret key, as RFC 8032 derives it (before clamping).
fn secret_scalar(sk: &SecretKey) -> [u8; 32] {
    let digest = Sha512::digest(sk.as_bytes());
    let mut scalar = [0u8; 32];
    scalar.copy_from_slice(&digest[..32]);
    scalar
}

/// Derives the X25519 secret validator `a`, with scalar `scalar`, shares with validator `b`.
///
/// Returns `None` if `b`'s public key is not a valid point or gives the all-zero secret.
fn classical_secret(
    scalar: &[u8; 32],
    a: ValidatorIndex,
    b: ValidatorIndex,
    b_pk: &PublicKey,
) -> Option<[u8; 32]> {
    let point = CompressedEdwardsY(*b_pk.as_bytes()).decompress()?;
    let shared = point.to_montgomery().mul_clamped(*scalar);
    if shared.as_bytes() == &[0u8; 32] {
        return None;
    }
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    let mut hasher = Sha256::new();
    hasher.update(X25519_DOMAIN);
    hasher.update(lo.inner().to_le_bytes());
    hasher.update(hi.inner().to_le_bytes());
    hasher.update(shared.as_bytes());
    Some(hasher.finalize().into())
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use super::*;

    fn validators(n: u64) -> (Vec<SecretKey>, Vec<ValidatorInfo>) {
        let sks: Vec<_> = (0..n).map(|_| SecretKey::new(&mut rand::rng())).collect();
        let infos = sks
            .iter()
            .enumerate()
            .map(|(i, sk)| {
                let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 9000 + i as u16));
                ValidatorInfo {
                    id: ValidatorIndex::new(i as u64),
                    stake: crate::Stake::new(1),
                    pubkey: sk.to_pk(),
                    relay_key: RelayPublicKey::of(sk),
                    all2all_address: addr,
                    disseminator_address: addr,
                    repair_requester_address: addr,
                    repair_responder_address: addr,
                }
            })
            .collect();
        (sks, infos)
    }

    fn v(i: u64) -> ValidatorIndex {
        ValidatorIndex::new(i)
    }

    /// Whether a tag from `a` to `b` verifies at `b`.
    fn agree(a: &RelayKeys, b: &RelayKeys) -> bool {
        a.tag_to(b.own(), b"shred")
            .is_some_and(|tag| b.verify_from(a.own(), b"shred", &tag))
    }

    /// Delivers handshakes, and the answers to them, until none is left.
    fn deliver(keys: &[&RelayKeys], mut handshakes: Vec<RelayHandshake>, now: Instant) {
        while let Some(handshake) = handshakes.pop() {
            let receiver = keys[handshake.receiver.as_usize()];
            if let Some((_, answer)) = receiver.handle_handshake(&handshake, now) {
                handshakes.push(answer);
            }
        }
    }

    fn due(keys: &RelayKeys, now: Instant) -> Vec<RelayHandshake> {
        keys.due_handshakes(now)
            .into_iter()
            .map(|(_, h)| h)
            .collect()
    }

    #[test]
    fn pairs_agree() {
        let (sks, infos) = validators(4);
        let keys = RelayKeys::local_cluster(&sks, &infos);
        for a in &keys {
            for b in &keys {
                assert!(agree(a, b));
            }
        }
        assert!(keys.iter().all(|k| k.next_round().is_none()));
    }

    #[test]
    fn tags_bind_everything() {
        let (sks, infos) = validators(3);
        let keys = RelayKeys::local_cluster(&sks, &infos);
        let tag = keys[0].tag_to(v(1), b"shred").unwrap();

        // another message
        assert!(!keys[1].verify_from(v(0), b"shrex", &tag));
        // another claimed sender
        assert!(!keys[1].verify_from(v(2), b"shred", &tag));
        // another receiver, even with the right sender
        assert!(!keys[2].verify_from(v(0), b"shred", &tag));
        // the reverse direction
        assert!(!keys[0].verify_from(v(1), b"shred", &tag));
        // a forged tag
        let mut forged = tag;
        forged[0] ^= 1;
        assert!(!keys[1].verify_from(v(0), b"shred", &forged));
    }

    #[test]
    fn no_key_before_the_handshake() {
        let (sks, infos) = validators(2);
        let a = RelayKeys::new(v(0), &sks[0], &infos);
        let b = RelayKeys::new(v(1), &sks[1], &infos);
        assert!(a.tag_to(v(1), b"x").is_none());
        assert!(!agree(&a, &b));
        // the key with itself is ready at once
        assert!(agree(&a, &a));
        // and the first round of handshakes is due at once
        assert!(a.next_round().is_some_and(|due| due <= Instant::now()));
    }

    #[test]
    fn handshakes_give_the_local_cluster_keys() {
        let (sks, infos) = validators(3);
        let keys: Vec<_> = (0..3)
            .map(|i| RelayKeys::new(v(i), &sks[i as usize], &infos))
            .collect();
        let refs: Vec<_> = keys.iter().collect();
        let now = Instant::now();

        // only validator 0 sends, the others answer
        deliver(&refs, due(&keys[0], now), now);
        assert!(agree(&keys[0], &keys[1]) && agree(&keys[1], &keys[0]));
        assert!(agree(&keys[0], &keys[2]));
        assert!(!agree(&keys[1], &keys[2]));
        deliver(&refs, due(&keys[1], now), now);

        let local = RelayKeys::local_cluster(&sks, &infos);
        for (a, b) in [(0, 1), (1, 0), (0, 2), (2, 0), (1, 2), (2, 1)] {
            assert!(agree(&keys[a], &local[b]), "{a} and {b}");
        }
    }

    #[test]
    fn handshakes_stop_once_confirmed() {
        let (sks, infos) = validators(2);
        let a = RelayKeys::new(v(0), &sks[0], &infos);
        let b = RelayKeys::new(v(1), &sks[1], &infos);
        let now = Instant::now();
        let first = due(&a, now);
        assert_eq!(first.len(), 1);
        assert!(first[0].confirm.is_none());
        // not again before the retry
        assert!(due(&a, now).is_empty());

        // b answers with its ciphertext and a confirmation, but takes no key yet
        let (address, second) = b.handle_handshake(&first[0], now).unwrap();
        assert_eq!(address, infos[0].disseminator_address);
        assert!(second.answer && !second.has_key && second.confirm.is_some());
        assert!(!b.has_key(v(0)));
        // a checks the confirmation, takes the key, and confirms it in turn
        let (_, third) = a.handle_handshake(&second, now).unwrap();
        assert!(a.has_key(v(1)) && third.has_key);
        // b takes the key, and its answer shows a that b holds it
        let later = now + ANSWER_INTERVAL;
        let (_, fourth) = b.handle_handshake(&third, later).unwrap();
        assert!(b.has_key(v(0)) && fourth.has_key);
        assert!(a.handle_handshake(&fourth, later).is_none());
        let much_later = later + HANDSHAKE_RETRY;
        assert!(due(&a, much_later).is_empty() && a.next_round().is_none());
        assert!(due(&b, much_later).is_empty());
        assert!(agree(&a, &b) && agree(&b, &a));
    }

    #[test]
    fn retries_until_the_peer_answers() {
        let (sks, infos) = validators(2);
        let a = RelayKeys::new(v(0), &sks[0], &infos);
        let mut now = Instant::now();
        // every handshake is lost
        for _ in 0..3 {
            assert_eq!(due(&a, now).len(), 1);
            now += HANDSHAKE_RETRY;
        }
    }

    #[test]
    fn restart_keeps_the_key() {
        let (sks, infos) = validators(2);
        let local = RelayKeys::local_cluster(&sks, &infos);
        // validator 0 restarts and lost everything it learned
        let restarted = RelayKeys::new(v(0), &sks[0], &infos);
        let now = Instant::now();
        let refs = [&restarted, &local[1]];
        deliver(&refs, due(&restarted, now), now);
        assert!(agree(&restarted, &local[1]) && agree(&local[1], &restarted));
    }

    #[test]
    fn answers_are_rate_limited() {
        let (sks, infos) = validators(2);
        let a = RelayKeys::new(v(0), &sks[0], &infos);
        let b = RelayKeys::new(v(1), &sks[1], &infos);
        let now = Instant::now();
        let handshake = a.handshake(v(1)).unwrap();
        assert!(b.handle_handshake(&handshake, now).is_some());
        // a replay right away is not answered, but takes b's next round off hold
        assert!(b.handle_handshake(&handshake, now).is_none());
        assert!(
            b.handle_handshake(&handshake, now + ANSWER_INTERVAL)
                .is_some()
        );
    }

    #[test]
    fn invalid_handshakes_are_ignored() {
        let (sks, infos) = validators(3);
        let a = RelayKeys::new(v(0), &sks[0], &infos);
        let b = RelayKeys::new(v(1), &sks[1], &infos);
        let now = Instant::now();
        let genuine = a.handshake(v(1)).unwrap();

        let mut tag = genuine.clone();
        tag.tag[0] ^= 1;
        let mut ciphertext = genuine.clone();
        ciphertext.ciphertext[0] ^= 1;
        let mut flag = genuine.clone();
        flag.has_key = true;
        let mut sender = genuine.clone();
        sender.sender = v(2);
        let mut receiver = genuine.clone();
        receiver.receiver = v(2);
        let mut unknown = genuine.clone();
        unknown.sender = v(7);
        for handshake in [tag, ciphertext, flag, sender, receiver, unknown] {
            assert!(b.handle_handshake(&handshake, now).is_none());
            assert!(!b.has_key(v(0)) && !b.has_key(v(2)));
        }
        // the genuine one is answered, and the exchange completes
        let refs = [&a, &b];
        deliver(&refs, vec![genuine], now);
        assert!(agree(&a, &b) && agree(&b, &a));
    }

    /// A handshake forged by an adversary that knows the pair's X25519 secret, as a quantum
    /// one could, with a ciphertext of its own choosing.
    fn forge(keys: &RelayKeys, from: u64, has_key: bool, answer: bool) -> RelayHandshake {
        let peer = keys.peers[from as usize].as_ref().unwrap();
        let ciphertext = [7; CIPHERTEXT_BYTES];
        // the adversary knows the secret of its own ciphertext, but not the one `keys`
        // encapsulated to the claimed sender, so it can only guess the confirmation
        let confirm = Some([9; TAG_LEN]);
        let tag = handshake_tag(
            peer,
            v(from),
            keys.own(),
            &ciphertext,
            has_key,
            answer,
            confirm.as_ref(),
        );
        RelayHandshake {
            sender: v(from),
            receiver: keys.own(),
            ciphertext,
            has_key,
            answer,
            confirm,
            tag,
        }
    }

    #[test]
    fn breaking_x25519_changes_no_key() {
        let (sks, infos) = validators(2);
        let local = RelayKeys::local_cluster(&sks, &infos);
        let fresh = RelayKeys::new(v(1), &sks[1], &infos);
        let now = Instant::now();
        for (has_key, answer) in [(false, false), (true, false), (false, true), (true, true)] {
            // an established key is never replaced
            let _ = local[1].handle_handshake(&forge(&local[1], 0, has_key, answer), now);
            assert!(agree(&local[0], &local[1]) && agree(&local[1], &local[0]));
            // and a validator without one takes none
            let _ = fresh.handle_handshake(&forge(&fresh, 0, has_key, answer), now);
            assert!(!fresh.has_key(v(0)));
        }
        // the genuine exchange still completes after the forgeries
        let refs = [&local[0], &fresh];
        deliver(
            &refs,
            vec![local[0].handshake(v(1)).unwrap()],
            now + ANSWER_INTERVAL,
        );
        assert!(agree(&local[0], &fresh) && agree(&fresh, &local[0]));
    }

    #[test]
    fn confirmations_are_not_reflected() {
        // b's confirmation, sent back to b as if it came from a, does not verify
        let (sks, infos) = validators(2);
        let a = RelayKeys::new(v(0), &sks[0], &infos);
        let b = RelayKeys::new(v(1), &sks[1], &infos);
        let now = Instant::now();
        let (_, from_b) = b
            .handle_handshake(&a.handshake(v(1)).unwrap(), now)
            .unwrap();
        let peer = b.peers[0].as_ref().unwrap();
        let mut reflected = from_b;
        reflected.sender = v(0);
        reflected.receiver = v(1);
        reflected.ciphertext = *a.peers[1].as_ref().unwrap().ciphertext;
        reflected.tag = handshake_tag(
            peer,
            v(0),
            v(1),
            &reflected.ciphertext,
            reflected.has_key,
            reflected.answer,
            reflected.confirm.as_ref(),
        );
        let _ = b.handle_handshake(&reflected, now + ANSWER_INTERVAL);
        assert!(!b.has_key(v(0)));
    }

    #[test]
    fn unknown_validator() {
        let (sks, infos) = validators(2);
        let keys = RelayKeys::new(v(0), &sks[0], &infos);
        let far = v(7);
        assert!(keys.tag_to(far, b"x").is_none());
        assert!(!keys.verify_from(far, b"x", &[0; TAG_LEN]));
        assert!(keys.handshake(far).is_none());
    }

    #[test]
    fn low_order_key_is_unusable() {
        let (sks, mut infos) = validators(2);
        // the Edwards identity point, a low-order point
        let mut identity = [0u8; 32];
        identity[0] = 1;
        infos[1].pubkey = PublicKey::from_bytes_for_test(identity);
        let keys = RelayKeys::new(v(0), &sks[0], &infos);
        assert!(keys.handshake(v(1)).is_none());
        assert!(keys.tag_to(v(1), b"x").is_none());
        assert!(!keys.verify_from(v(1), b"x", &[0; TAG_LEN]));
    }

    #[test]
    fn invalid_relay_key_is_unusable() {
        let (sks, mut infos) = validators(2);
        // coefficients must be below the modulus 3329, and 0xffff is not
        infos[1].relay_key = RelayPublicKey::from_bytes([0xff; RELAY_PUBLIC_KEY_BYTES]);
        let keys = RelayKeys::local_cluster(&sks, &infos);
        assert!(keys[0].handshake(v(1)).is_none());
        assert!(!agree(&keys[0], &keys[1]));
        assert!(due(&keys[0], Instant::now()).is_empty());
    }

    #[test]
    fn relay_public_key_round_trips() {
        let (sks, _) = validators(1);
        let key = RelayPublicKey::of(&sks[0]);
        assert_eq!(RelayPublicKey::of(&sks[0]), key);
        let json = serde_json::to_string(&key).unwrap();
        assert_eq!(serde_json::from_str::<RelayPublicKey>(&json).unwrap(), key);
        // wrong length, or not hex
        assert!(serde_json::from_str::<RelayPublicKey>("\"00\"").is_err());
        let not_hex = format!("\"{}\"", "zz".repeat(RELAY_PUBLIC_KEY_BYTES));
        assert!(serde_json::from_str::<RelayPublicKey>(&not_hex).is_err());
    }

    #[test]
    fn handshake_fits_a_packet() {
        let (sks, infos) = validators(2);
        let a = RelayKeys::new(v(0), &sks[0], &infos);
        let packet = crate::disseminator::DisseminatorPacket::Handshake(Box::new(
            a.handshake(v(1)).unwrap(),
        ));
        assert!(crate::serialize(&packet).len() <= crate::network::MTU_BYTES);
    }
}
