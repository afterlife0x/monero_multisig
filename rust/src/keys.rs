//! The keys of one device: an identity key that signs, and an encryption key
//! that receives envelopes.

use core::fmt;

use hpke::{kem::XWing, Deserializable as _, Kem as _, Serializable as _};
use rand_core::{CryptoRng, RngCore};
use thiserror::Error;
use transcript::{RecommendedTranscript, Transcript as _};
use zeroize::Zeroizing;

use crate::{IdentityKey, IdentitySigner};

type XWingPublicKey = <XWing as hpke::Kem>::PublicKey;
type XWingPrivateKey = <XWing as hpke::Kem>::PrivateKey;

/// Length of an encoded [`EncryptionKey`]: an X-Wing encapsulation key.
pub const ENCRYPTION_KEY_LEN: usize = 1216;

/// Length of encoded [`MemberKeys`]: identity key, then encryption key.
pub const MEMBER_KEYS_LEN: usize = 32 + ENCRYPTION_KEY_LEN;

/// Why a key encoding was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Error)]
pub enum KeyError {
  /// Not a valid Ed25519 point, or a point of small order.
  #[error("invalid identity key")]
  InvalidIdentityKey,
  /// Not a valid X-Wing encapsulation key.
  #[error("invalid encryption key")]
  InvalidEncryptionKey,
  /// The encoding has the wrong length.
  #[error("wrong key encoding length")]
  WrongLength,
}

/// The public encryption key of one device: an X-Wing (ML-KEM-768 + X25519)
/// encapsulation key, used as the HPKE recipient key of envelopes.
#[derive(Clone, PartialEq, Eq)]
pub struct EncryptionKey(XWingPublicKey);

impl EncryptionKey {
  /// Decodes a key.
  ///
  /// # Errors
  ///
  /// [`KeyError::WrongLength`] or [`KeyError::InvalidEncryptionKey`].
  pub fn from_bytes(bytes: &[u8]) -> Result<EncryptionKey, KeyError> {
    if bytes.len() != ENCRYPTION_KEY_LEN {
      return Err(KeyError::WrongLength);
    }
    // X-Wing keys end with the X25519 half. A low-order one would make that
    // half contribute nothing to the shared secret; refuse it.
    let mut x25519 = [0u8; 32];
    x25519.copy_from_slice(&bytes[ENCRYPTION_KEY_LEN - 32..]);
    let times_cofactor =
      curve25519_dalek::montgomery::MontgomeryPoint(x25519) * curve25519_dalek::Scalar::from(8u8);
    if times_cofactor.to_bytes() == [0u8; 32] {
      return Err(KeyError::InvalidEncryptionKey);
    }
    XWingPublicKey::from_bytes(bytes)
      .map(EncryptionKey)
      .map_err(|_| KeyError::InvalidEncryptionKey)
  }

  /// The encoding of the key.
  #[must_use]
  pub fn to_bytes(&self) -> Vec<u8> {
    self.0.to_bytes().to_vec()
  }

  pub(crate) fn hpke(&self) -> &XWingPublicKey {
    &self.0
  }
}

impl fmt::Debug for EncryptionKey {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    // 1216 bytes are not useful in logs; a short digest identifies the key.
    let mut transcript = RecommendedTranscript::new(b"Monero Multisig encryption key debug");
    transcript.append_message(b"key", self.to_bytes());
    let digest = transcript.rng_seed(b"digest");
    write!(f, "EncryptionKey(")?;
    for byte in &digest[..8] {
      write!(f, "{byte:02x}")?;
    }
    write!(f, "…)")
  }
}

/// The public keys of one group member, pinned together in a roster.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MemberKeys {
  identity: IdentityKey,
  encryption: EncryptionKey,
}

impl MemberKeys {
  /// Pairs an identity key with an encryption key.
  #[must_use]
  pub fn new(identity: IdentityKey, encryption: EncryptionKey) -> MemberKeys {
    MemberKeys {
      identity,
      encryption,
    }
  }

  /// The key that signs this member's statements.
  #[must_use]
  pub fn identity(&self) -> &IdentityKey {
    &self.identity
  }

  /// The key envelopes to this member are encrypted to.
  #[must_use]
  pub fn encryption(&self) -> &EncryptionKey {
    &self.encryption
  }

  /// `identity || encryption`, [`MEMBER_KEYS_LEN`] bytes.
  #[must_use]
  pub fn to_bytes(&self) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(MEMBER_KEYS_LEN);
    bytes.extend_from_slice(&self.identity.to_bytes());
    bytes.extend_from_slice(&self.encryption.to_bytes());
    bytes
  }

  /// Decodes `identity || encryption`.
  ///
  /// # Errors
  ///
  /// [`KeyError`] if the length or either key is invalid.
  pub fn from_bytes(bytes: &[u8]) -> Result<MemberKeys, KeyError> {
    if bytes.len() != MEMBER_KEYS_LEN {
      return Err(KeyError::WrongLength);
    }
    let (identity, encryption) = bytes.split_at(32);
    let identity: &[u8; 32] = identity.try_into().map_err(|_| KeyError::WrongLength)?;
    Ok(MemberKeys {
      identity: IdentityKey::from_bytes(identity)?,
      encryption: EncryptionKey::from_bytes(encryption)?,
    })
  }

  /// A 32-byte digest of both keys, for people to compare when they pin a
  /// member (`docs/multisig.md` §4).
  #[must_use]
  pub fn fingerprint(&self) -> [u8; 32] {
    let mut transcript = RecommendedTranscript::new(b"Monero Multisig member fingerprint v1");
    transcript.append_message(b"identity", self.identity.to_bytes());
    transcript.append_message(b"encryption", self.encryption.to_bytes());
    transcript.rng_seed(b"fingerprint")
  }
}

/// The secret keys of this device.
///
/// Both keys live in memory and are wiped on drop. Storage at rest, sealed by
/// a hardware-backed key, belongs to the platform layer (`docs/multisig.md`
/// §3).
pub struct DeviceKeys {
  identity: IdentitySigner,
  decryption: XWingPrivateKey,
  public: MemberKeys,
}

impl DeviceKeys {
  /// Generates both keys from `rng`.
  ///
  /// The X-Wing key pair comes from HPKE's `DeriveKeyPair` over 64 bytes of
  /// `rng` output, the derivation that the HPKE known-answer tests check.
  #[must_use]
  pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> DeviceKeys {
    let identity = IdentitySigner::generate(rng);
    let mut ikm = Zeroizing::new([0u8; 64]);
    rng.fill_bytes(ikm.as_mut());
    let (decryption, encryption) = XWing::derive_keypair(ikm.as_ref());
    let public = MemberKeys::new(identity.public_key(), EncryptionKey(encryption));
    DeviceKeys {
      identity,
      decryption,
      public,
    }
  }

  /// The public keys to pin in other members' rosters.
  #[must_use]
  pub fn public(&self) -> &MemberKeys {
    &self.public
  }

  pub(crate) fn identity(&self) -> &IdentitySigner {
    &self.identity
  }

  pub(crate) fn decryption(&self) -> &XWingPrivateKey {
    &self.decryption
  }

  /// `version ‖ identity secret (32) ‖ X-Wing decapsulation seed (32)`, for
  /// sealed storage only.
  pub(crate) fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(65));
    bytes.push(DEVICE_KEYS_VERSION);
    bytes.extend_from_slice(self.identity.secret_bytes().as_ref());
    bytes.extend_from_slice(self.decryption.to_bytes().as_ref());
    bytes
  }

  /// Rebuilds the keys, and their public half, from
  /// [`DeviceKeys::to_secret_bytes`].
  pub(crate) fn from_secret_bytes(bytes: &[u8]) -> Result<DeviceKeys, KeyError> {
    if bytes.len() != 65 || bytes[0] != DEVICE_KEYS_VERSION {
      return Err(KeyError::WrongLength);
    }
    let mut identity = Zeroizing::new([0u8; 32]);
    identity.copy_from_slice(&bytes[1..33]);
    let identity = IdentitySigner::from_secret_bytes(&identity);
    let decryption =
      XWingPrivateKey::from_bytes(&bytes[33..65]).map_err(|_| KeyError::InvalidEncryptionKey)?;
    let encryption = EncryptionKey(XWing::sk_to_pk(&decryption));
    let public = MemberKeys::new(identity.public_key(), encryption);
    Ok(DeviceKeys {
      identity,
      decryption,
      public,
    })
  }
}

const DEVICE_KEYS_VERSION: u8 = 1;

impl fmt::Debug for DeviceKeys {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("DeviceKeys")
      .field("public", &self.public)
      .finish_non_exhaustive()
  }
}
