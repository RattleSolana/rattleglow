// Copyright (c) Rattleglow contributors
// SPDX-License-Identifier: Apache-2.0

//! Write-ahead log of the one-time keys an [`AxSigner`](super::AxSigner) used.
//!
//! A one-time key that signs two different messages leaks enough of its secret for
//! anyone to forge a third. The signer refuses to do that, but only for keys it knows
//! are used. This log makes that knowledge survive a restart: every newly used key is
//! appended and flushed to disk before its signature is handed out.
//!
//! # Format
//!
//! The file starts with a header naming the signer, followed by fixed-size records:
//!
//! ```text
//! header: magic (8) | cluster tag (11) | validator (8) | first signable slot (8) | checksum (8)
//! record: slot (8) | key index (1) | signed block hash (32) | checksum (8)
//! ```
//!
//! Integers are little-endian. Checksums are the first 8 bytes of a SHA-256 hash:
//! the header's checksum covers the header before it, and a record's checksum covers
//! the header without its checksum followed by the record before it, which binds every
//! record to its log.
//!
//! # Crash consistency
//!
//! A log is created explicitly, see [`create`], and opening a missing or truncated log
//! fails: silently starting over would forget every used key.
//!
//! A crash while appending can leave the last record cut short, or, on file systems
//! that extend a file before writing its data, full of zeros. Such a record was never
//! flushed, so its signature was never handed out, and it is dropped on open. Any other
//! damage, including a full-length last record with a bad checksum, fails the open, as
//! the record could be one whose signature was handed out.
//!
//! An append that fails leaves the log unusable until it is opened anew, and its signer
//! refuses to sign until then: the log may lack the key whose append failed.
//!
//! The log is rewritten without the records of forgotten slots when it is opened,
//! and after every [`COMPACT_AFTER_RECORDS`] appended records. Rewriting goes through
//! a temporary file renamed over the log, so a crash leaves either the old or the new log.
//!
//! A lock file next to the log keeps two processes from signing with one log.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use thiserror::Error;

use super::{AxClusterTag, CLUSTER_TAG_BYTES};
use crate::{Slot, ValidatorIndex};

/// Identifies a used-key log file, and the version of its format.
const MAGIC: [u8; 8] = *b"RGAXUK01";
/// Length of a checksum.
const CHECKSUM_BYTES: usize = 8;
/// Length of the header without its checksum.
const HEADER_BODY_BYTES: usize = MAGIC.len() + CLUSTER_TAG_BYTES + 8 + 8;
/// Length of the header.
const HEADER_BYTES: usize = HEADER_BODY_BYTES + CHECKSUM_BYTES;
/// Length of a record without its checksum.
const RECORD_BODY_BYTES: usize = 8 + 1 + 32;
/// Length of a record.
const RECORD_BYTES: usize = RECORD_BODY_BYTES + CHECKSUM_BYTES;

/// Number of appended records after which the log is compacted.
///
/// About 3 MB of records, or about 4,700 slots of a validator that uses all
/// [`KEYS_PER_SLOT`](super::KEYS_PER_SLOT) keys in every slot, so compaction is rare.
pub const COMPACT_AFTER_RECORDS: u64 = 1 << 16;

/// Errors from opening or writing a used-key log, see the [module documentation](self).
#[derive(Debug, Error)]
pub enum UsedKeyLogError {
    /// Reading or writing the log failed.
    #[error("used-key log i/o failed: {0}")]
    Io(#[from] io::Error),
    /// There is no log at the path. Logs are created explicitly, see [`create`].
    #[error("there is no used-key log at the path")]
    Missing,
    /// There already is a file at the path a log is to be created at.
    #[error("a file already exists where the used-key log is to be created")]
    AlreadyExists,
    /// An earlier append failed, so the log may not hold every used key.
    #[error("an earlier append to the used-key log failed")]
    Failed,
    /// Another process holds the log's lock file.
    #[error("used-key log is locked by another process")]
    Locked,
    /// The file is not a used-key log, or is of another version.
    #[error("file is not a used-key log of this version")]
    NotALog,
    /// The log belongs to another signer.
    #[error("used-key log belongs to another cluster or validator")]
    WrongSigner,
    /// A record before the last one is damaged.
    #[error("used-key log is damaged at byte {0}")]
    Damaged(u64),
}

/// What a [`UsedKeyLog`] remembers about the used keys of its signer.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct UsedKeys {
    /// The block hash every used key signed, all zero for keys that sign no block.
    pub(crate) used: BTreeMap<(Slot, u8), [u8; 32]>,
    /// First slot that can still be signed for.
    pub(crate) first_signable_slot: Slot,
}

/// Write-ahead log of used keys, see the [module documentation](self).
pub(crate) struct UsedKeyLog {
    path: PathBuf,
    file: File,
    header_body: [u8; HEADER_BODY_BYTES],
    /// Length of the log up to its last complete record.
    len: u64,
    appended_since_compaction: u64,
    /// Whether an append failed, see [`Self::append`].
    failed: bool,
    /// Held for as long as the log is open, see [`Self::open`].
    _lock: File,
}

impl UsedKeyLog {
    /// Opens the log at `path` and returns what it holds.
    ///
    /// Keys of slots before `first_signable_slot` are forgotten, where that slot is the
    /// latest one recorded minus `retention_slots`. The log is compacted accordingly.
    ///
    /// # Errors
    ///
    /// - [`UsedKeyLogError::Locked`] if another process has the log open.
    /// - [`UsedKeyLogError::Missing`] if there is no file at `path`.
    /// - [`UsedKeyLogError::NotALog`] or [`UsedKeyLogError::Damaged`] if the file is not
    ///   a valid log.
    /// - [`UsedKeyLogError::WrongSigner`] if the log belongs to another signer.
    /// - [`UsedKeyLogError::Io`] if reading or writing fails.
    pub(super) fn open(
        path: &Path,
        cluster: AxClusterTag,
        validator: ValidatorIndex,
        retention_slots: u64,
    ) -> Result<(Self, UsedKeys), UsedKeyLogError> {
        let lock = lock(path)?;
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Err(UsedKeyLogError::Missing);
            }
            Err(err) => return Err(err.into()),
        };
        let mut used_keys = parse(&bytes, cluster, validator)?;
        if let Some(((latest, _), _)) = used_keys.used.last_key_value() {
            let oldest = Slot::new(latest.inner().saturating_sub(retention_slots));
            forget_before(&mut used_keys, oldest);
        }

        let (file, len) = write_compacted(path, cluster, validator, &used_keys)?;
        let log = Self {
            path: path.to_path_buf(),
            file,
            header_body: header_body(cluster, validator, used_keys.first_signable_slot),
            len,
            appended_since_compaction: 0,
            failed: false,
            _lock: lock,
        };
        Ok((log, used_keys))
    }

    /// Appends the newly used key and flushes it to disk.
    ///
    /// # Errors
    ///
    /// - [`UsedKeyLogError::Io`] if writing or flushing fails. The key may or may not be
    ///   recorded then, so it has to be treated as used, and its signature withheld.
    ///   The log is unusable from then on: it may hold part of a record, and the key is
    ///   not durably recorded, so a retry must not hand out its signature either.
    /// - [`UsedKeyLogError::Failed`] if an earlier append failed.
    pub(super) fn append(
        &mut self,
        slot: Slot,
        key_index: u8,
        signed_hash: &[u8; 32],
    ) -> Result<(), UsedKeyLogError> {
        if self.failed {
            return Err(UsedKeyLogError::Failed);
        }
        let mut record = [0; RECORD_BYTES];
        record[..8].copy_from_slice(&slot.inner().to_le_bytes());
        record[8] = key_index;
        record[9..RECORD_BODY_BYTES].copy_from_slice(signed_hash);
        let checksum = checksum(&self.header_body, &record[..RECORD_BODY_BYTES]);
        record[RECORD_BODY_BYTES..].copy_from_slice(&checksum);
        // PERF: One flush per newly used key. A correct validator uses a handful per slot.
        let written = self
            .file
            .write_all(&record)
            .and_then(|()| self.file.sync_data());
        if let Err(err) = written {
            self.failed = true;
            // NOTE: Best effort, so that a restart finds no partial record. If this fails
            // too, a partial record is the last one, which opening drops.
            let _ = self.file.set_len(self.len);
            return Err(err.into());
        }
        self.len = self.len.saturating_add(RECORD_BYTES as u64);
        self.appended_since_compaction = self.appended_since_compaction.saturating_add(1);
        Ok(())
    }

    /// Makes every later write fail, as a full or failing disk would.
    #[cfg(test)]
    pub(super) fn fail_writes_for_test(&mut self) {
        self.file = File::open(&self.path).expect("the log exists");
    }

    /// Returns `true` iff an append failed, after which the log may miss a used key.
    pub(super) const fn has_failed(&self) -> bool {
        self.failed
    }

    /// Returns `true` iff enough records were appended for compaction to be worthwhile.
    pub(super) const fn wants_compaction(&self) -> bool {
        self.appended_since_compaction >= COMPACT_AFTER_RECORDS
    }

    /// Rewrites the log to hold exactly `used_keys`.
    ///
    /// # Errors
    ///
    /// Returns [`UsedKeyLogError::Io`] if writing fails. The old log stays in place then,
    /// and compaction is next tried after another [`COMPACT_AFTER_RECORDS`] appends.
    pub(super) fn compact(
        &mut self,
        cluster: AxClusterTag,
        validator: ValidatorIndex,
        used_keys: &UsedKeys,
    ) -> Result<(), UsedKeyLogError> {
        // NOTE: Reset before trying, so a failing disk does not stall every signature.
        self.appended_since_compaction = 0;
        let (file, len) = write_compacted(&self.path, cluster, validator, used_keys)?;
        self.file = file;
        self.len = len;
        self.header_body = header_body(cluster, validator, used_keys.first_signable_slot);
        Ok(())
    }
}

/// Creates an empty log at `path` for the given signer.
///
/// # Errors
///
/// - [`UsedKeyLogError::AlreadyExists`] if there is a file at `path`.
/// - [`UsedKeyLogError::Locked`] if another process holds the lock of a log at `path`.
/// - [`UsedKeyLogError::Io`] if writing fails.
pub fn create(
    path: &Path,
    cluster: AxClusterTag,
    validator: ValidatorIndex,
) -> Result<(), UsedKeyLogError> {
    let _lock = lock(path)?;
    if fs::exists(path)? {
        return Err(UsedKeyLogError::AlreadyExists);
    }
    write_compacted(path, cluster, validator, &UsedKeys::default())?;
    Ok(())
}

/// Takes the lock of the log at `path`, which is held as long as the returned file is open.
fn lock(path: &Path) -> Result<File, UsedKeyLogError> {
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(lock_path(path))?;
    match lock.try_lock() {
        Ok(()) => Ok(lock),
        Err(fs::TryLockError::WouldBlock) => Err(UsedKeyLogError::Locked),
        Err(fs::TryLockError::Error(err)) => Err(err.into()),
    }
}

/// Forgets the used keys of slots before `oldest`, and with that gives up signing for them.
pub(super) fn forget_before(used_keys: &mut UsedKeys, oldest: Slot) {
    if oldest > used_keys.first_signable_slot {
        used_keys.first_signable_slot = oldest;
        used_keys.used = used_keys.used.split_off(&(oldest, 0));
    }
}

/// Returns the path of the lock file of the log at `path`.
fn lock_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".lock");
    PathBuf::from(name)
}

/// Returns the header of a log, without its checksum.
fn header_body(
    cluster: AxClusterTag,
    validator: ValidatorIndex,
    first_signable_slot: Slot,
) -> [u8; HEADER_BODY_BYTES] {
    let mut header = [0; HEADER_BODY_BYTES];
    let (magic, rest) = header.split_at_mut(MAGIC.len());
    magic.copy_from_slice(&MAGIC);
    let (tag, rest) = rest.split_at_mut(CLUSTER_TAG_BYTES);
    tag.copy_from_slice(&cluster.0);
    rest[..8].copy_from_slice(&validator.inner().to_le_bytes());
    rest[8..].copy_from_slice(&first_signable_slot.inner().to_le_bytes());
    header
}

/// Returns the checksum of `bytes`, bound to the log with the given header.
fn checksum(header_body: &[u8], bytes: &[u8]) -> [u8; CHECKSUM_BYTES] {
    let digest = Sha256::new()
        .chain_update(header_body)
        .chain_update(bytes)
        .finalize();
    let mut checksum = [0; CHECKSUM_BYTES];
    checksum.copy_from_slice(&digest[..CHECKSUM_BYTES]);
    checksum
}

/// Parses the bytes of a log, dropping a last record that a crash left incomplete.
fn parse(
    bytes: &[u8],
    cluster: AxClusterTag,
    validator: ValidatorIndex,
) -> Result<UsedKeys, UsedKeyLogError> {
    // NOTE: Logs are written whole through a renamed temporary file, so a log shorter
    // than its header was truncated after the fact, and may have lost records.
    let Some((header, records)) = bytes.split_at_checked(HEADER_BYTES) else {
        return Err(UsedKeyLogError::NotALog);
    };
    let (body, header_checksum) = header.split_at(HEADER_BODY_BYTES);
    if body[..MAGIC.len()] != MAGIC || checksum(&[], body) != header_checksum {
        return Err(UsedKeyLogError::NotALog);
    }
    let first_signable_slot = read_u64(&body[HEADER_BODY_BYTES - 8..]);
    if body[..HEADER_BODY_BYTES - 8]
        != header_body(cluster, validator, Slot::new(0))[..HEADER_BODY_BYTES - 8]
    {
        return Err(UsedKeyLogError::WrongSigner);
    }

    let mut used_keys = UsedKeys {
        used: BTreeMap::new(),
        first_signable_slot: Slot::new(first_signable_slot),
    };
    let num_records = records.len().div_ceil(RECORD_BYTES);
    for (i, record) in records.chunks(RECORD_BYTES).enumerate() {
        let is_last = i.saturating_add(1) == num_records;
        let intact = record.len() == RECORD_BYTES
            && checksum(body, &record[..RECORD_BODY_BYTES]) == record[RECORD_BODY_BYTES..];
        if !intact {
            let incomplete = record.len() < RECORD_BYTES || record.iter().all(|b| *b == 0);
            if is_last && incomplete {
                break;
            }
            let offset = i.saturating_mul(RECORD_BYTES).saturating_add(HEADER_BYTES);
            return Err(UsedKeyLogError::Damaged(offset as u64));
        }
        let slot = read_u64(record);
        let mut signed_hash = [0; 32];
        signed_hash.copy_from_slice(&record[9..RECORD_BODY_BYTES]);
        if Slot::new(slot) >= used_keys.first_signable_slot {
            used_keys
                .used
                .insert((Slot::new(slot), record[8]), signed_hash);
        }
    }
    Ok(used_keys)
}

/// Reads a little-endian `u64` from the first 8 bytes.
fn read_u64(bytes: &[u8]) -> u64 {
    let first = bytes.first_chunk().expect("callers pass at least 8 bytes");
    u64::from_le_bytes(*first)
}

/// Atomically replaces the log at `path` with one holding exactly `used_keys`.
///
/// Returns the new log file, opened for appending, and its length.
fn write_compacted(
    path: &Path,
    cluster: AxClusterTag,
    validator: ValidatorIndex,
    used_keys: &UsedKeys,
) -> Result<(File, u64), UsedKeyLogError> {
    let body = header_body(cluster, validator, used_keys.first_signable_slot);
    let mut bytes = Vec::with_capacity(
        (used_keys.used.len().saturating_mul(RECORD_BYTES)).saturating_add(HEADER_BYTES),
    );
    bytes.extend_from_slice(&body);
    bytes.extend_from_slice(&checksum(&[], &body));
    for ((slot, key_index), signed_hash) in &used_keys.used {
        let start = bytes.len();
        bytes.extend_from_slice(&slot.inner().to_le_bytes());
        bytes.push(*key_index);
        bytes.extend_from_slice(signed_hash);
        let record_checksum = checksum(&body, &bytes[start..]);
        bytes.extend_from_slice(&record_checksum);
    }

    let mut tmp_name = path.as_os_str().to_owned();
    tmp_name.push(".tmp");
    let tmp_path = PathBuf::from(tmp_name);
    let mut tmp = File::create(&tmp_path)?;
    tmp.write_all(&bytes)?;
    tmp.sync_all()?;
    drop(tmp);
    fs::rename(&tmp_path, path)?;
    // NOTE: The rename itself only survives a crash once the directory is flushed.
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    File::open(dir)?.sync_all()?;
    let file = OpenOptions::new().append(true).open(path)?;
    Ok((file, bytes.len() as u64))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLUSTER: AxClusterTag = AxClusterTag::new(&[9; 32]);
    const RETENTION: u64 = 100;

    fn open(path: &Path) -> Result<(UsedKeyLog, UsedKeys), UsedKeyLogError> {
        UsedKeyLog::open(path, CLUSTER, ValidatorIndex::new(3), RETENTION)
    }

    /// Creates a log in a new temporary directory, and returns the directory and path.
    fn new_log() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("used.log");
        create(&path, CLUSTER, ValidatorIndex::new(3)).unwrap();
        (dir, path)
    }

    #[test]
    fn records_survive_reopening() {
        let (_dir, path) = new_log();
        let (mut log, used) = open(&path).unwrap();
        assert_eq!(used, UsedKeys::default());
        log.append(Slot::new(5), 0, &[1; 32]).unwrap();
        log.append(Slot::new(5), 9, &[0; 32]).unwrap();
        log.append(Slot::new(6), 4, &[2; 32]).unwrap();
        drop(log);

        let (_log, used) = open(&path).unwrap();
        let expected = BTreeMap::from([
            ((Slot::new(5), 0), [1; 32]),
            ((Slot::new(5), 9), [0; 32]),
            ((Slot::new(6), 4), [2; 32]),
        ]);
        assert_eq!(used.used, expected);
        assert_eq!(used.first_signable_slot, Slot::new(0));
    }

    #[test]
    fn second_open_is_locked() {
        let (_dir, path) = new_log();
        let (_log, _) = open(&path).unwrap();
        assert!(matches!(open(&path), Err(UsedKeyLogError::Locked)));
    }

    #[test]
    fn wrong_signer() {
        let (_dir, path) = new_log();
        let other_validator = UsedKeyLog::open(&path, CLUSTER, ValidatorIndex::new(4), RETENTION);
        assert!(matches!(other_validator, Err(UsedKeyLogError::WrongSigner)));
        let other_cluster = AxClusterTag::new(&[8; 32]);
        let other_cluster =
            UsedKeyLog::open(&path, other_cluster, ValidatorIndex::new(3), RETENTION);
        assert!(matches!(other_cluster, Err(UsedKeyLogError::WrongSigner)));
    }

    #[test]
    fn not_a_log() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("used.log");
        fs::write(&path, [0x42; 100]).unwrap();
        assert!(matches!(open(&path), Err(UsedKeyLogError::NotALog)));
    }

    #[test]
    fn missing_log_is_not_created_on_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("used.log");
        assert!(matches!(open(&path), Err(UsedKeyLogError::Missing)));
        assert!(!path.exists());
    }

    #[test]
    fn truncated_log_fails() {
        let (_dir, path) = new_log();
        for len in [0, 1, HEADER_BYTES as u64 - 1] {
            let file = OpenOptions::new().write(true).open(&path).unwrap();
            file.set_len(len).unwrap();
            drop(file);
            assert!(matches!(open(&path), Err(UsedKeyLogError::NotALog)));
        }
    }

    #[test]
    fn create_refuses_to_overwrite() {
        let (_dir, path) = new_log();
        let (mut log, _) = open(&path).unwrap();
        log.append(Slot::new(1), 0, &[1; 32]).unwrap();
        drop(log);
        let again = create(&path, CLUSTER, ValidatorIndex::new(3));
        assert!(matches!(again, Err(UsedKeyLogError::AlreadyExists)));
        let (_log, used) = open(&path).unwrap();
        assert_eq!(used.used.len(), 1);
    }

    #[test]
    fn failed_append_disables_the_log() {
        let (_dir, path) = new_log();
        let (mut log, _) = open(&path).unwrap();
        log.append(Slot::new(1), 0, &[1; 32]).unwrap();
        // make writes fail, as a full or failing disk would
        log.file = File::open(&path).unwrap();
        assert!(matches!(
            log.append(Slot::new(2), 0, &[2; 32]),
            Err(UsedKeyLogError::Io(_))
        ));
        assert!(log.has_failed());
        // even once writes work again, the log stays disabled
        log.file = OpenOptions::new().append(true).open(&path).unwrap();
        assert!(matches!(
            log.append(Slot::new(3), 0, &[3; 32]),
            Err(UsedKeyLogError::Failed)
        ));
        drop(log);
        let (_log, used) = open(&path).unwrap();
        assert_eq!(used.used.len(), 1);
    }

    #[test]
    fn torn_last_record_is_dropped() {
        let (_dir, path) = new_log();
        let (mut log, _) = open(&path).unwrap();
        log.append(Slot::new(1), 0, &[1; 32]).unwrap();
        log.append(Slot::new(2), 0, &[2; 32]).unwrap();
        drop(log);

        // cut the last record short, as a crash during its write could
        let len = fs::metadata(&path).unwrap().len();
        let file = OpenOptions::new().write(true).open(&path).unwrap();
        file.set_len(len - 10).unwrap();
        drop(file);
        let (mut log, used) = open(&path).unwrap();
        assert_eq!(used.used.len(), 1);
        // appending after the drop leaves a well-formed log
        log.append(Slot::new(3), 0, &[3; 32]).unwrap();
        drop(log);
        let (_log, used) = open(&path).unwrap();
        assert_eq!(used.used.len(), 2);
    }

    #[test]
    fn zeroed_last_record_is_dropped() {
        let (_dir, path) = new_log();
        let (mut log, _) = open(&path).unwrap();
        log.append(Slot::new(1), 0, &[1; 32]).unwrap();
        drop(log);
        let mut bytes = fs::read(&path).unwrap();
        bytes.extend_from_slice(&[0; RECORD_BYTES]);
        fs::write(&path, bytes).unwrap();
        let (_log, used) = open(&path).unwrap();
        assert_eq!(used.used.len(), 1);
    }

    #[test]
    fn garbled_full_last_record_fails() {
        let (_dir, path) = new_log();
        let (mut log, _) = open(&path).unwrap();
        log.append(Slot::new(1), 0, &[1; 32]).unwrap();
        log.append(Slot::new(2), 0, &[2; 32]).unwrap();
        drop(log);
        // a flipped bit in a flushed record is damage, not a torn write
        let mut bytes = fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        fs::write(&path, bytes).unwrap();
        let offset = (HEADER_BYTES + RECORD_BYTES) as u64;
        assert!(matches!(open(&path), Err(UsedKeyLogError::Damaged(o)) if o == offset));
    }

    #[test]
    fn damaged_middle_record_fails() {
        let (_dir, path) = new_log();
        let (mut log, _) = open(&path).unwrap();
        log.append(Slot::new(1), 0, &[1; 32]).unwrap();
        log.append(Slot::new(2), 0, &[2; 32]).unwrap();
        drop(log);
        let mut bytes = fs::read(&path).unwrap();
        bytes[HEADER_BYTES + 12] ^= 1;
        fs::write(&path, bytes).unwrap();
        assert!(matches!(
            open(&path),
            Err(UsedKeyLogError::Damaged(offset)) if offset == HEADER_BYTES as u64
        ));
    }

    #[test]
    fn old_slots_are_forgotten_and_compacted() {
        let (_dir, path) = new_log();
        let (mut log, _) = open(&path).unwrap();
        for slot in 0..250 {
            log.append(Slot::new(slot), 9, &[0; 32]).unwrap();
        }
        drop(log);

        let (_log, used) = open(&path).unwrap();
        assert_eq!(used.first_signable_slot, Slot::new(249 - RETENTION));
        assert_eq!(used.used.len(), RETENTION as usize + 1);
        let len = fs::metadata(&path).unwrap().len() as usize;
        assert_eq!(len, HEADER_BYTES + (RETENTION as usize + 1) * RECORD_BYTES);
    }

    #[test]
    fn compaction_keeps_first_signable_slot() {
        let (_dir, path) = new_log();
        let (mut log, mut used) = open(&path).unwrap();
        forget_before(&mut used, Slot::new(40));
        log.compact(CLUSTER, ValidatorIndex::new(3), &used).unwrap();
        log.append(Slot::new(41), 0, &[7; 32]).unwrap();
        drop(log);
        let (_log, used) = open(&path).unwrap();
        assert_eq!(used.first_signable_slot, Slot::new(40));
        assert_eq!(used.used.len(), 1);
    }
}
