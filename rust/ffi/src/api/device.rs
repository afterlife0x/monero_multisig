//! This device's keys and a group's roster.

use flutter_rust_bridge::frb;
use rand_core::OsRng;

use monero_multisig_core::{DeviceKeys, GroupParams, MemberKeys, Roster};

use super::error::MultisigError;

/// This device's identity and decryption keys. Never leaves Rust unsealed.
#[frb(opaque)]
pub struct DeviceKeysHandle(pub(crate) DeviceKeys);

impl DeviceKeysHandle {
  /// New random keys.
  pub fn generate() -> DeviceKeysHandle {
    DeviceKeysHandle(DeviceKeys::generate(&mut OsRng))
  }

  /// The public keys to share with the other members.
  #[frb(sync)]
  pub fn public_keys(&self) -> Vec<u8> {
    self.0.public().to_bytes()
  }

  /// A 32-byte digest of the public keys, for members to compare out of band.
  #[frb(sync)]
  pub fn fingerprint(&self) -> Vec<u8> {
    self.0.public().fingerprint().to_vec()
  }
}

/// The public keys of a group's members, in participant order.
#[frb(opaque)]
pub struct RosterHandle {
  pub(crate) params: GroupParams,
  pub(crate) roster: Roster,
}

impl RosterHandle {
  /// Builds a roster for a `threshold`-of-`members.len()` group.
  ///
  /// Refuses invalid parameters, malformed keys and repeated keys.
  #[frb(sync)]
  pub fn new(threshold: u16, members: Vec<Vec<u8>>) -> Result<RosterHandle, MultisigError> {
    let participants =
      u16::try_from(members.len()).map_err(|_| MultisigError::bad_input("too many members"))?;
    let params = GroupParams::new(threshold, participants)?;
    let members = members
      .iter()
      .map(|bytes| MemberKeys::from_bytes(bytes))
      .collect::<Result<Vec<_>, _>>()?;
    let roster = Roster::new(params, members)?;
    Ok(RosterHandle { params, roster })
  }

  /// The number of members.
  #[frb(sync)]
  pub fn size(&self) -> u16 {
    self.params.participants()
  }

  /// The signatures required.
  #[frb(sync)]
  pub fn threshold(&self) -> u16 {
    self.params.threshold()
  }

  /// The participant index of `device` in this roster, if it is a member.
  #[frb(sync)]
  pub fn index_of(&self, device: &DeviceKeysHandle) -> Option<u16> {
    self
      .roster
      .members()
      .iter()
      .position(|member| member == device.0.public())
      .and_then(|position| u16::try_from(position + 1).ok())
  }

  /// The fingerprint of member `index`.
  #[frb(sync)]
  pub fn fingerprint(&self, index: u16) -> Option<Vec<u8>> {
    self
      .roster
      .member(index)
      .map(|member| member.fingerprint().to_vec())
  }
}
