//! Monero threshold key generation, signing and wallet operations.
//!
//! The core is independent of the host UI, storage provider and transport.
//! The companion FFI crate lives in the same workspace under `ffi/`.
//!
//! - [`GroupParams`]: `t`-of-`n` parameters with the limits of the design.
//! - [`DeviceKeys`] and [`MemberKeys`]: each device's identity key (Ed25519,
//!   signs) and encryption key (X-Wing, receives envelopes), pinned together
//!   in a [`Roster`].
//! - [`ceremony`]: group creation with `PedPoP` (`dkg-pedpop`) plus the
//!   transcript confirmation that the library leaves to its caller.
//! - [`envelope`]: signed, encrypted envelopes for protocol messages, and
//!   proofs of equivocation.
//! - [`signing`]: proposals, local reconstruction and FROSTLASS signing of
//!   Monero transactions with `monero-wallet`.
//! - [`wallet`]: the group wallet's outputs, spends, balance and history, kept
//!   in sync with a node.
//!
//! - [`storage`]: secrets at rest, encrypted with a key the platform protects.
//! - [`backup`]: a member's backup file, encrypted with a passphrase.
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![warn(clippy::pedantic)]

pub mod backup;
pub mod ceremony;
pub mod envelope;
mod error;
mod identity;
mod keys;
mod params;
mod roster;
pub mod signing;
pub mod storage;
pub mod wallet;

pub use error::CeremonyError;
pub use identity::{IdentityKey, IdentitySignature, IdentitySigner};
pub use keys::{
  DeviceKeys, EncryptionKey, KeyError, MemberKeys, ENCRYPTION_KEY_LEN, MEMBER_KEYS_LEN,
};
pub use params::{GroupParams, MAX_PARTICIPANTS, MIN_THRESHOLD};
pub use roster::Roster;

/// The curve of the group keys: Ed25519, as used by Monero spend keys.
pub use modular_frost::curve::Ed25519;
