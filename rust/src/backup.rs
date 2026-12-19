//! A member's backup file (`docs/multisig.md` §6): this device's keys and its
//! keys for one group, encrypted with a passphrase the user chooses.
//!
//! Each device's share of a group exists only on that device, wrapped by a
//! hardware key that never leaves it ([`crate::storage`]). Without a backup,
//! a lost phone is a lost share, and in a group that needs every member, lost
//! funds. The file lets the same member continue on a new phone; it never
//! holds another member's share, so it adds no signer.
//!
//! The protection is the one Cake Wallet uses for its own backups and for
//! Guardian share files (`cake_backup` version 2): PBKDF2-HMAC-SHA512 with
//! [`ITERATIONS`] iterations and a random 16-byte salt, then
//! XChaCha20-Poly1305. A file is
//!
//! `magic "CKMB" ‖ version ‖ salt (16) ‖ iterations (u32 LE) ‖ nonce (24) ‖
//! ciphertext ‖ tag (16)`
//!
//! and everything before the ciphertext is associated data. The plaintext is
//! the device's secret keys, the member's group keys and the app's details of
//! the group (its name, network, restore height...), each with its length. The
//! details are opaque here; they are authenticated with the rest, so a file
//! cannot be changed without the passphrase.
//!
//! On import, the device keys must be the roster's keys for the member the
//! group keys belong to, and the group keys are checked against their group
//! as when they are opened from storage.

use chacha20poly1305::{
  aead::{Aead as _, KeyInit as _, Payload},
  XChaCha20Poly1305, XNonce,
};
use hmac::{Hmac, Mac as _};
use rand_core::{CryptoRng, RngCore};
use sha2::Sha512;
use zeroize::{Zeroize as _, Zeroizing};

use crate::{ceremony::GroupKeys, storage::StorageError, DeviceKeys};

const MAGIC: [u8; 4] = *b"CKMB";
const VERSION: u8 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const HEADER_LEN: usize = MAGIC.len() + 1 + SALT_LEN + 4 + NONCE_LEN;

/// PBKDF2-HMAC-SHA512 iterations for new files: OWASP's recommendation, as in
/// `cake_backup` version 2.
pub const ITERATIONS: u32 = 120_000;
/// Files with fewer iterations are refused, and so are files with more than
/// [`MAX_ITERATIONS`], which would only make the app hang.
pub const MIN_ITERATIONS: u32 = 100_000;
/// See [`MIN_ITERATIONS`].
pub const MAX_ITERATIONS: u32 = 10_000_000;
/// The shortest passphrase accepted, in characters, as for Guardian share
/// files.
pub const MIN_PASSPHRASE_CHARS: usize = 12;
/// The largest file read. A group of the largest size is far below it.
pub const MAX_FILE_LEN: usize = 1 << 20;
/// The largest details accepted.
pub const MAX_DETAILS_LEN: usize = 64 * 1024;

/// What a backup file restores.
pub struct MemberBackup {
  /// The member's device keys (identity and decryption).
  pub device: DeviceKeys,
  /// The member's keys for the group.
  pub keys: GroupKeys,
  /// The app's details of the group, as they were exported.
  pub details: Vec<u8>,
}

impl core::fmt::Debug for MemberBackup {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.write_str("MemberBackup(…)")
  }
}

/// Encrypts a member's keys for one group, and the app's `details`, with
/// `passphrase`.
///
/// # Errors
///
/// [`StorageError::InvalidContent`] if the passphrase is shorter than
/// [`MIN_PASSPHRASE_CHARS`], the details are larger than [`MAX_DETAILS_LEN`],
/// or `device` is not the member `keys` belong to.
pub fn export<R: RngCore + CryptoRng>(
  device: &DeviceKeys,
  keys: &GroupKeys,
  details: &[u8],
  passphrase: &str,
  rng: &mut R,
) -> Result<Vec<u8>, StorageError> {
  export_with(device, keys, details, passphrase, ITERATIONS, rng)
}

fn export_with<R: RngCore + CryptoRng>(
  device: &DeviceKeys,
  keys: &GroupKeys,
  details: &[u8],
  passphrase: &str,
  iterations: u32,
  rng: &mut R,
) -> Result<Vec<u8>, StorageError> {
  if passphrase.chars().count() < MIN_PASSPHRASE_CHARS {
    return Err(invalid("the passphrase is too short"));
  }
  if details.len() > MAX_DETAILS_LEN {
    return Err(invalid("the details are too large"));
  }
  check_member(device, keys)?;

  let mut plaintext = Zeroizing::new(Vec::new());
  put(&mut plaintext, &device.to_secret_bytes())?;
  put(&mut plaintext, &keys.to_secret_bytes())?;
  put(&mut plaintext, details)?;

  let mut salt = [0u8; SALT_LEN];
  rng.fill_bytes(&mut salt);
  let mut nonce = [0u8; NONCE_LEN];
  rng.fill_bytes(&mut nonce);
  let mut file = Vec::with_capacity(HEADER_LEN + plaintext.len() + TAG_LEN);
  file.extend_from_slice(&MAGIC);
  file.push(VERSION);
  file.extend_from_slice(&salt);
  file.extend_from_slice(&iterations.to_le_bytes());
  file.extend_from_slice(&nonce);

  let key = derive(passphrase, &salt, iterations);
  let ciphertext = XChaCha20Poly1305::new(&(*key).into())
    .encrypt(
      &XNonce::from(nonce),
      Payload {
        msg: &plaintext,
        aad: &file,
      },
    )
    .map_err(|_| StorageError::Malformed)?;
  file.extend_from_slice(&ciphertext);
  if file.len() > MAX_FILE_LEN {
    return Err(invalid("the group is too large for a backup file"));
  }
  Ok(file)
}

/// Whether `bytes` look like a backup file (before asking for the passphrase).
#[must_use]
pub fn is_backup(bytes: &[u8]) -> bool {
  bytes.len() >= HEADER_LEN + TAG_LEN && bytes[..MAGIC.len()] == MAGIC
}

/// Opens a backup file with `passphrase`.
///
/// # Errors
///
/// [`StorageError::Malformed`] for a file that is not a backup of this
/// format, [`StorageError::DecryptionFailed`] for a wrong passphrase or a
/// modified file (the two cannot be told apart), and
/// [`StorageError::InvalidContent`] for keys that do not decode or do not
/// belong together.
pub fn import(file: &[u8], passphrase: &str) -> Result<MemberBackup, StorageError> {
  if file.len() > MAX_FILE_LEN || !is_backup(file) || file[MAGIC.len()] != VERSION {
    return Err(StorageError::Malformed);
  }
  let mut at = MAGIC.len() + 1;
  let salt = &file[at..at + SALT_LEN];
  at += SALT_LEN;
  let iterations = u32::from_le_bytes(
    file[at..at + 4]
      .try_into()
      .map_err(|_| StorageError::Malformed)?,
  );
  at += 4;
  if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
    return Err(StorageError::Malformed);
  }
  let nonce: [u8; NONCE_LEN] = file[at..at + NONCE_LEN]
    .try_into()
    .map_err(|_| StorageError::Malformed)?;
  let key = derive(passphrase, salt, iterations);
  let plaintext = Zeroizing::new(
    XChaCha20Poly1305::new(&(*key).into())
      .decrypt(
        &XNonce::from(nonce),
        Payload {
          msg: &file[HEADER_LEN..],
          aad: &file[..HEADER_LEN],
        },
      )
      .map_err(|_| StorageError::DecryptionFailed)?,
  );

  let mut reader: &[u8] = &plaintext;
  let device = DeviceKeys::from_secret_bytes(take(&mut reader)?)
    .map_err(|error| StorageError::InvalidContent(error.to_string()))?;
  let keys = GroupKeys::from_secret_bytes(take(&mut reader)?)
    .map_err(|error| StorageError::InvalidContent(error.to_string()))?;
  let details = take(&mut reader)?.to_vec();
  if !reader.is_empty() || details.len() > MAX_DETAILS_LEN {
    return Err(invalid("the file has unexpected content"));
  }
  check_member(&device, &keys)?;
  Ok(MemberBackup {
    device,
    keys,
    details,
  })
}

/// The device keys must be the roster's keys at the member's own index.
fn check_member(device: &DeviceKeys, keys: &GroupKeys) -> Result<(), StorageError> {
  match keys.descriptor().roster().member(keys.participant()) {
    Some(member) if member == device.public() => Ok(()),
    _ => Err(invalid("the device keys are not this member's")),
  }
}

/// PBKDF2-HMAC-SHA512 (RFC 8018), first 32 bytes: one block is enough, since
/// the key is shorter than one SHA-512 output.
fn derive(passphrase: &str, salt: &[u8], iterations: u32) -> Zeroizing<[u8; 32]> {
  let prf = Hmac::<Sha512>::new_from_slice(passphrase.as_bytes())
    .unwrap_or_else(|_| unreachable!("HMAC accepts keys of any length"));
  let mut mac = prf.clone();
  mac.update(salt);
  mac.update(&1u32.to_be_bytes());
  let mut block = mac.finalize().into_bytes();
  let mut sum = block;
  for _ in 1..iterations {
    let mut mac = prf.clone();
    mac.update(&block);
    block.zeroize();
    block = mac.finalize().into_bytes();
    for (total, byte) in sum.iter_mut().zip(block.iter()) {
      *total ^= byte;
    }
  }
  let mut key = Zeroizing::new([0u8; 32]);
  key.copy_from_slice(&sum[..32]);
  block.zeroize();
  sum.zeroize();
  key
}

fn put(bytes: &mut Vec<u8>, field: &[u8]) -> Result<(), StorageError> {
  let length = u32::try_from(field.len()).map_err(|_| StorageError::Malformed)?;
  bytes.extend_from_slice(&length.to_le_bytes());
  bytes.extend_from_slice(field);
  Ok(())
}

fn take<'a>(reader: &mut &'a [u8]) -> Result<&'a [u8], StorageError> {
  if reader.len() < 4 {
    return Err(invalid("the file is truncated"));
  }
  let (length, rest) = reader.split_at(4);
  let length = usize::try_from(u32::from_le_bytes(
    length.try_into().map_err(|_| StorageError::Malformed)?,
  ))
  .map_err(|_| StorageError::Malformed)?;
  if rest.len() < length {
    return Err(invalid("the file is truncated"));
  }
  let (field, rest) = rest.split_at(length);
  *reader = rest;
  Ok(field)
}

fn invalid(reason: &str) -> StorageError {
  StorageError::InvalidContent(reason.to_owned())
}

#[cfg(test)]
mod tests {
  use super::*;

  fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, b| {
      let _ = write!(text, "{b:02x}");
      text
    })
  }

  // Expected values from Python's hashlib.pbkdf2_hmac("sha512", ...)[:32].
  #[test]
  fn pbkdf2_matches_known_answers() {
    assert_eq!(
      hex(derive("password", b"salt", 1).as_ref()),
      "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252"
    );
    assert_eq!(
      hex(derive("password", b"salt", 2).as_ref()),
      "e1d9c16aa681708a45f5c7c4e215ceb66e011a2e9f0040713f18aefdb866d53c"
    );
    let salt: Vec<u8> = (0..16).collect();
    assert_eq!(
      hex(derive("correct horse battery", &salt, 1000).as_ref()),
      "4e8c45522e72ddfa6b6515bf57a0aea51dae20361fbb2e6b96c17d67813ae3c9"
    );
  }
}
