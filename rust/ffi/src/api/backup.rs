//! A member's backup file (`docs/multisig.md` §6). The keys stay in Rust:
//! Dart passes the passphrase in and gets an encrypted file out, and an
//! imported file comes back sealed with this device's wrapping key.

use flutter_rust_bridge::frb;
use rand_core::OsRng;

use monero_multisig_core::{
  backup,
  storage::{self, StorageError},
};

use super::{
  ceremony::GroupKeysHandle, device::DeviceKeysHandle, error::MultisigError,
  storage::WrappingKeyHandle,
};

/// The shortest passphrase [`export_member_backup`] accepts, in characters.
#[frb(sync)]
pub fn member_backup_min_passphrase() -> u32 {
  u32::try_from(backup::MIN_PASSPHRASE_CHARS).unwrap_or(u32::MAX)
}

/// This device's keys for one group, and the app's `details` of the group,
/// encrypted with `passphrase` (PBKDF2-HMAC-SHA512, XChaCha20-Poly1305).
/// Refused (`badInput`) for a passphrase shorter than
/// [`member_backup_min_passphrase`] or keys of another member.
pub fn export_member_backup(
  device: &DeviceKeysHandle,
  keys: &GroupKeysHandle,
  details: Vec<u8>,
  passphrase: String,
) -> Result<Vec<u8>, MultisigError> {
  backup::export(&device.0, &keys.0, &details, &passphrase, &mut OsRng)
    .map_err(|error| MultisigError::bad_input(&error.to_string()))
}

/// Whether `file` looks like a member backup, before asking for its
/// passphrase.
#[frb(sync)]
pub fn is_member_backup(file: Vec<u8>) -> bool {
  backup::is_backup(&file)
}

/// What a backup file restores, already sealed with this device's wrapping
/// key: the keys never reach Dart in the clear.
pub struct RestoredMember {
  /// The member's device keys, as `seal_device_keys` seals them.
  pub device_record: Vec<u8>,
  /// The member's group keys, as `seal_group_keys` seals them.
  pub group_record: Vec<u8>,
  /// The app's details of the group, as exported.
  pub details: Vec<u8>,
}

/// Opens a backup file and seals what it holds with `key`. `storage` for a
/// wrong passphrase or a modified file (they cannot be told apart),
/// `badInput` for a file of another kind or keys that do not belong
/// together.
pub fn import_member_backup(
  file: Vec<u8>,
  passphrase: String,
  key: &WrappingKeyHandle,
) -> Result<RestoredMember, MultisigError> {
  let restored = match backup::import(&file, &passphrase) {
    Ok(restored) => restored,
    Err(error @ StorageError::DecryptionFailed) => return Err(MultisigError::from(error)),
    Err(error) => return Err(MultisigError::bad_input(&error.to_string())),
  };
  Ok(RestoredMember {
    device_record: storage::store_device_keys(key.inner(), &restored.device, &mut OsRng)?,
    group_record: storage::store_group_keys(key.inner(), &restored.keys, &mut OsRng)?,
    details: restored.details,
  })
}
