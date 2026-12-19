use core::fmt;

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use rand_core::{CryptoRng, RngCore};

use crate::{CeremonyError, KeyError};

/// The public identity key of one device (Ed25519).
///
/// A ceremony only accepts identity keys that were pinned before it started:
/// verified in person or out of band (`docs/multisig.md` §4).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct IdentityKey(VerifyingKey);

impl IdentityKey {
  /// Decodes a key.
  ///
  /// # Errors
  ///
  /// [`KeyError::InvalidIdentityKey`] for encodings that are not a valid
  /// point, and for points of small order.
  pub fn from_bytes(bytes: &[u8; 32]) -> Result<IdentityKey, KeyError> {
    let key = VerifyingKey::from_bytes(bytes).map_err(|_| KeyError::InvalidIdentityKey)?;
    if key.is_weak() {
      return Err(KeyError::InvalidIdentityKey);
    }
    Ok(IdentityKey(key))
  }

  /// The 32-byte encoding of the key.
  #[must_use]
  pub fn to_bytes(&self) -> [u8; 32] {
    self.0.to_bytes()
  }

  /// Verifies `signature` over `message` under `domain`, with the strict
  /// verification rules of `ed25519-dalek` (no malleable signatures, no small
  /// order components).
  pub(crate) fn verify(
    &self,
    domain: &[u8],
    message: &[u8],
    signature: &IdentitySignature,
  ) -> bool {
    match domain_separated(domain, message) {
      Some(bytes) => self.0.verify_strict(&bytes, &signature.0).is_ok(),
      None => false,
    }
  }
}

/// A signature made by an identity key.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct IdentitySignature(Signature);

impl IdentitySignature {
  /// Decodes a 64-byte signature. Validity is only known when it is verified.
  #[must_use]
  pub fn from_bytes(bytes: &[u8; 64]) -> IdentitySignature {
    IdentitySignature(Signature::from_bytes(bytes))
  }

  /// The 64-byte encoding of the signature.
  #[must_use]
  pub fn to_bytes(&self) -> [u8; 64] {
    self.0.to_bytes()
  }
}

/// The signing half of a device identity.
///
/// This is a software key held in memory and wiped on drop. Storage at rest,
/// sealed by a hardware-backed key, belongs to the platform layer
/// (`docs/multisig.md` §3).
pub struct IdentitySigner(SigningKey);

impl IdentitySigner {
  /// The 32-byte secret, for sealed storage only.
  pub(crate) fn secret_bytes(&self) -> zeroize::Zeroizing<[u8; 32]> {
    zeroize::Zeroizing::new(self.0.to_bytes())
  }

  /// Rebuilds a signer from [`IdentitySigner::secret_bytes`].
  pub(crate) fn from_secret_bytes(secret: &[u8; 32]) -> IdentitySigner {
    IdentitySigner(SigningKey::from_bytes(secret))
  }

  /// Generates a new identity.
  #[must_use]
  pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> IdentitySigner {
    IdentitySigner(SigningKey::generate(rng))
  }

  /// The public key to pin in other participants' rosters.
  #[must_use]
  pub fn public_key(&self) -> IdentityKey {
    IdentityKey(self.0.verifying_key())
  }

  /// Signs `message` under `domain`.
  pub(crate) fn sign(
    &self,
    domain: &[u8],
    message: &[u8],
  ) -> Result<IdentitySignature, CeremonyError> {
    let bytes = domain_separated(domain, message).ok_or(CeremonyError::Library(String::from(
      "message too large to sign",
    )))?;
    Ok(IdentitySignature(self.0.sign(&bytes)))
  }
}

impl fmt::Debug for IdentitySigner {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("IdentitySigner")
      .field("public_key", &self.public_key())
      .finish_non_exhaustive()
  }
}

/// `len(domain) || domain || message`, with the length as 8 little-endian
/// bytes, so that no (domain, message) pair encodes like another.
fn domain_separated(domain: &[u8], message: &[u8]) -> Option<Vec<u8>> {
  let length = u64::try_from(domain.len()).ok()?;
  let mut bytes = Vec::with_capacity(8 + domain.len() + message.len());
  bytes.extend_from_slice(&length.to_le_bytes());
  bytes.extend_from_slice(domain);
  bytes.extend_from_slice(message);
  Some(bytes)
}
