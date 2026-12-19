//! Secrets at rest (`docs/multisig.md` §3).
//!
//! The platform keeps one random 32-byte [`WrappingKey`] and protects it with
//! hardware: on iOS, sealed to a Secure Enclave key that requires the device
//! owner (as the Guardians vault does); on Android, a Keystore key. This module
//! encrypts each secret record with that key.
//!
//! A record is `magic "CKMV" ‖ version ‖ kind ‖ nonce (24) ‖ ciphertext ‖ tag
//! (16)`, encrypted with XChaCha20-Poly1305. The first six bytes are the
//! associated data, so a record of one kind cannot be opened as another. The
//! 24-byte nonce is random; at that size random nonces do not repeat in
//! practice.
//!
//! Keys loaded from a record are also checked against their own group (see
//! [`load_group_keys`]), so a record encrypted under the right key but holding
//! inconsistent keys is refused too.

use chacha20poly1305::{
  aead::{Aead as _, KeyInit as _, Payload},
  XChaCha20Poly1305, XNonce,
};
use rand_core::{CryptoRng, RngCore};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::{ceremony::GroupKeys, wallet::GroupWallet, DeviceKeys};

const MAGIC: [u8; 4] = *b"CKMV";
const VERSION: u8 = 1;
const HEADER_LEN: usize = 6;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

/// Why a record could not be sealed or opened.
#[derive(Clone, PartialEq, Eq, Debug, Error)]
pub enum StorageError {
  /// Not a record of this format, or of another kind.
  #[error("malformed record")]
  Malformed,
  /// The record does not decrypt with this key: wrong key or modified bytes.
  #[error("the record does not open with this key")]
  DecryptionFailed,
  /// The record opened but its content is invalid.
  #[error("invalid content: {0}")]
  InvalidContent(String),
}

/// What a record holds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RecordKind {
  /// A device's identity and decryption keys.
  DeviceKeys,
  /// A member's key share, the group's view key and descriptor.
  GroupKeys,
  /// The wallet state.
  WalletState,
}

impl RecordKind {
  fn byte(self) -> u8 {
    match self {
      RecordKind::DeviceKeys => 1,
      RecordKind::GroupKeys => 2,
      RecordKind::WalletState => 3,
    }
  }
}

/// The 32-byte key the platform protects. Wiped on drop.
pub struct WrappingKey(Zeroizing<[u8; 32]>);

impl WrappingKey {
  /// A new random key.
  #[must_use]
  pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> WrappingKey {
    let mut key = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(key.as_mut());
    WrappingKey(key)
  }

  /// The key, as the platform unwrapped it.
  #[must_use]
  pub fn from_bytes(bytes: Zeroizing<[u8; 32]>) -> WrappingKey {
    WrappingKey(bytes)
  }

  /// The key, for the platform to wrap.
  #[must_use]
  pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
    self.0.clone()
  }

  fn cipher(&self) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(&(*self.0).into())
  }
}

impl core::fmt::Debug for WrappingKey {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.write_str("WrappingKey(…)")
  }
}

/// Encrypts `plaintext` as a record of `kind`.
///
/// # Errors
///
/// [`StorageError::Malformed`] if encryption fails (it cannot for in-memory
/// buffers).
pub fn seal<R: RngCore + CryptoRng>(
  key: &WrappingKey,
  kind: RecordKind,
  plaintext: &[u8],
  rng: &mut R,
) -> Result<Vec<u8>, StorageError> {
  let header = header(kind);
  let mut nonce = [0u8; NONCE_LEN];
  rng.fill_bytes(&mut nonce);
  let ciphertext = key
    .cipher()
    .encrypt(
      &XNonce::from(nonce),
      Payload {
        msg: plaintext,
        aad: &header,
      },
    )
    .map_err(|_| StorageError::Malformed)?;
  let mut record = Vec::with_capacity(HEADER_LEN + NONCE_LEN + ciphertext.len());
  record.extend_from_slice(&header);
  record.extend_from_slice(&nonce);
  record.extend_from_slice(&ciphertext);
  Ok(record)
}

/// Decrypts a record of `kind`.
///
/// # Errors
///
/// [`StorageError::Malformed`] for another format or kind, and
/// [`StorageError::DecryptionFailed`] for a wrong key or modified bytes.
pub fn open(
  key: &WrappingKey,
  kind: RecordKind,
  record: &[u8],
) -> Result<Zeroizing<Vec<u8>>, StorageError> {
  if record.len() < HEADER_LEN + NONCE_LEN + TAG_LEN || record[..HEADER_LEN] != header(kind) {
    return Err(StorageError::Malformed);
  }
  let nonce: [u8; NONCE_LEN] = record[HEADER_LEN..HEADER_LEN + NONCE_LEN]
    .try_into()
    .map_err(|_| StorageError::Malformed)?;
  key
    .cipher()
    .decrypt(
      &XNonce::from(nonce),
      Payload {
        msg: &record[HEADER_LEN + NONCE_LEN..],
        aad: &record[..HEADER_LEN],
      },
    )
    .map(Zeroizing::new)
    .map_err(|_| StorageError::DecryptionFailed)
}

/// Seals a device's keys.
///
/// # Errors
///
/// See [`seal`].
pub fn store_device_keys<R: RngCore + CryptoRng>(
  key: &WrappingKey,
  device: &DeviceKeys,
  rng: &mut R,
) -> Result<Vec<u8>, StorageError> {
  seal(key, RecordKind::DeviceKeys, &device.to_secret_bytes(), rng)
}

/// Opens a device's keys.
///
/// # Errors
///
/// See [`open`]; [`StorageError::InvalidContent`] for keys that do not decode.
pub fn load_device_keys(key: &WrappingKey, record: &[u8]) -> Result<DeviceKeys, StorageError> {
  let bytes = open(key, RecordKind::DeviceKeys, record)?;
  DeviceKeys::from_secret_bytes(&bytes)
    .map_err(|error| StorageError::InvalidContent(error.to_string()))
}

/// Seals a member's group keys.
///
/// # Errors
///
/// See [`seal`].
pub fn store_group_keys<R: RngCore + CryptoRng>(
  key: &WrappingKey,
  keys: &GroupKeys,
  rng: &mut R,
) -> Result<Vec<u8>, StorageError> {
  seal(key, RecordKind::GroupKeys, &keys.to_secret_bytes(), rng)
}

/// Opens a member's group keys and checks them against their group.
///
/// # Errors
///
/// See [`open`]; [`StorageError::InvalidContent`] for keys that do not decode
/// or do not match their descriptor.
pub fn load_group_keys(key: &WrappingKey, record: &[u8]) -> Result<GroupKeys, StorageError> {
  let bytes = open(key, RecordKind::GroupKeys, record)?;
  GroupKeys::from_secret_bytes(&bytes)
    .map_err(|error| StorageError::InvalidContent(error.to_string()))
}

/// Seals the wallet state.
///
/// # Errors
///
/// See [`seal`].
pub fn store_wallet<R: RngCore + CryptoRng>(
  key: &WrappingKey,
  wallet: &GroupWallet,
  rng: &mut R,
) -> Result<Vec<u8>, StorageError> {
  seal(
    key,
    RecordKind::WalletState,
    &Zeroizing::new(wallet.to_bytes()),
    rng,
  )
}

/// Opens the wallet state.
///
/// # Errors
///
/// See [`open`]; [`StorageError::InvalidContent`] for a state that does not
/// decode.
pub fn load_wallet(key: &WrappingKey, record: &[u8]) -> Result<GroupWallet, StorageError> {
  let bytes = open(key, RecordKind::WalletState, record)?;
  GroupWallet::from_bytes(&bytes).map_err(|error| StorageError::InvalidContent(error.to_string()))
}

fn header(kind: RecordKind) -> [u8; HEADER_LEN] {
  [MAGIC[0], MAGIC[1], MAGIC[2], MAGIC[3], VERSION, kind.byte()]
}
