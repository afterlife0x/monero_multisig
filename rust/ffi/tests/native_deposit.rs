//! The native deposit of the wrapping key: the source buffer is wiped, a
//! token is good for one claim only, and the claimed key is the deposited one.

use rand_core::{OsRng, RngCore};

use monero_multisig_core::{
  storage::{store_device_keys, WrappingKey},
  DeviceKeys,
};
use monero_multisig_ffi::{
  api::storage::{open_device_keys, WrappingKeyHandle},
  native::cake_multisig_deposit_wrapping_key,
};

fn deposit(key: &mut [u8]) -> i64 {
  // SAFETY: `key` is a valid, exclusive buffer of `key.len()` bytes.
  unsafe { cake_multisig_deposit_wrapping_key(key.as_mut_ptr(), key.len()) }
}

// One test: the deposit slot is process-wide.
#[test]
fn deposit_and_claim() {
  let mut key = [0u8; 32];
  OsRng.fill_bytes(&mut key);
  let original = key;
  let device = DeviceKeys::generate(&mut OsRng);
  let record = store_device_keys(
    &WrappingKey::from_bytes(original.into()),
    &device,
    &mut OsRng,
  )
  .unwrap();

  // Wrong sizes and null are refused and leave the buffer alone.
  let mut short = [7u8; 31];
  assert_eq!(deposit(&mut short), 0);
  assert_eq!(short, [7u8; 31]);
  // SAFETY: null is explicitly handled by the function.
  assert_eq!(
    unsafe { cake_multisig_deposit_wrapping_key(std::ptr::null_mut(), 32) },
    0
  );

  let token = deposit(&mut key);
  assert!(token > 0);
  assert_eq!(key, [0u8; 32], "the caller's copy is wiped");

  // A wrong token fails and leaves the key waiting.
  assert!(WrappingKeyHandle::claim(token ^ 1).is_err());
  assert!(WrappingKeyHandle::claim(0).is_err());
  let claimed = WrappingKeyHandle::claim(token).unwrap();
  assert_eq!(
    open_device_keys(&claimed, record.clone())
      .unwrap()
      .public_keys(),
    device.public().to_bytes()
  );
  // Single use.
  assert!(WrappingKeyHandle::claim(token).is_err());

  // A new deposit replaces an unclaimed one.
  let mut first = original;
  let stale = deposit(&mut first);
  let mut other = [9u8; 32];
  let fresh = deposit(&mut other);
  assert_ne!(stale, fresh);
  assert!(WrappingKeyHandle::claim(stale).is_err());
  assert!(open_device_keys(&WrappingKeyHandle::claim(fresh).unwrap(), record).is_err());
}
