//! Secrets at rest. Dart only sees sealed records; the 32-byte wrapping key
//! comes from the platform (Secure Enclave on iOS, Keystore on Android).

use flutter_rust_bridge::frb;
use rand_core::OsRng;
use zeroize::Zeroizing;

use monero_multisig_core::storage::{self, WrappingKey};

use monero_multisig_core::signing::view_pair;

use super::{
  ceremony::GroupKeysHandle, device::DeviceKeysHandle, error::MultisigError, wallet::WalletHandle,
};

/// The wrapping key, as the platform unwrapped it.
#[frb(opaque)]
pub struct WrappingKeyHandle(WrappingKey);

impl WrappingKeyHandle {
  /// Takes the key the platform deposited (see [`crate::native`]) with
  /// `token`. Each deposit can be claimed once.
  #[frb(sync)]
  pub fn claim(token: i64) -> Result<WrappingKeyHandle, MultisigError> {
    crate::native::claim(token)
      .map(WrappingKeyHandle)
      .ok_or_else(|| MultisigError::bad_input("no key waits under this token"))
  }

  /// Takes the 32-byte key from Dart, for platforms without a native path
  /// and for tests. The key then also exists in Dart's and the bridge's
  /// buffers, which are never wiped: prefer [`WrappingKeyHandle::claim`].
  #[frb(sync)]
  pub fn new(key: Vec<u8>) -> Result<WrappingKeyHandle, MultisigError> {
    let key = Zeroizing::new(key);
    let mut bytes = Zeroizing::new([0u8; 32]);
    if key.len() != bytes.len() {
      return Err(MultisigError::bad_input(
        "the wrapping key must be 32 bytes",
      ));
    }
    bytes.copy_from_slice(&key);
    Ok(WrappingKeyHandle(WrappingKey::from_bytes(bytes)))
  }
}

impl WrappingKeyHandle {
  pub(crate) fn inner(&self) -> &WrappingKey {
    &self.0
  }
}

/// Seals this device's keys.
pub fn seal_device_keys(
  key: &WrappingKeyHandle,
  device: &DeviceKeysHandle,
) -> Result<Vec<u8>, MultisigError> {
  Ok(storage::store_device_keys(&key.0, &device.0, &mut OsRng)?)
}

/// Opens this device's keys.
pub fn open_device_keys(
  key: &WrappingKeyHandle,
  record: Vec<u8>,
) -> Result<DeviceKeysHandle, MultisigError> {
  Ok(DeviceKeysHandle(storage::load_device_keys(
    &key.0, &record,
  )?))
}

/// Seals a member's group keys.
pub fn seal_group_keys(
  key: &WrappingKeyHandle,
  keys: &GroupKeysHandle,
) -> Result<Vec<u8>, MultisigError> {
  Ok(storage::store_group_keys(&key.0, &keys.0, &mut OsRng)?)
}

/// Opens a member's group keys and checks them against their group.
pub fn open_group_keys(
  key: &WrappingKeyHandle,
  record: Vec<u8>,
) -> Result<GroupKeysHandle, MultisigError> {
  Ok(GroupKeysHandle(storage::load_group_keys(&key.0, &record)?))
}

/// Seals the wallet state.
pub fn seal_wallet(
  key: &WrappingKeyHandle,
  wallet: &WalletHandle,
) -> Result<Vec<u8>, MultisigError> {
  let state = wallet.lock().clone();
  Ok(storage::store_wallet(&key.0, &state, &mut OsRng)?)
}

/// Opens the wallet state only if both public keys match this group.
pub fn open_wallet(
  key: &WrappingKeyHandle,
  keys: &GroupKeysHandle,
  record: Vec<u8>,
) -> Result<WalletHandle, MultisigError> {
  let state = storage::load_wallet(&key.0, &record)?;
  let view_pair = view_pair(&keys.0).map_err(MultisigError::from)?;
  state.check_view_pair(&view_pair)?;
  Ok(WalletHandle::from_state(state, view_pair))
}
