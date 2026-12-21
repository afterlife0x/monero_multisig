//! The path by which the platform hands the wrapping key to Rust without
//! passing it through Dart.
//!
//! The platform (Swift on iOS) unwraps the 32-byte key and calls
//! [`cake_multisig_deposit_wrapping_key`], which copies it here, overwrites
//! the caller's buffer and returns a random token. Dart then exchanges that
//! token for an opaque handle with `WrappingKeyHandle.claim`. Dart only ever
//! sees the token, never the key.
//!
//! One key waits at a time: a new deposit replaces (and wipes) an unclaimed
//! one, and a token is good for a single claim.

use std::sync::Mutex;

use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use monero_multisig_core::storage::WrappingKey;

struct Pending {
  token: i64,
  key: WrappingKey,
}

static PENDING: Mutex<Option<Pending>> = Mutex::new(None);

/// Copies a 32-byte key from `key`, overwrites those bytes with zeros and
/// returns a positive token for one claim, or 0 if `key` is null or `len` is
/// not 32 (the buffer is then left untouched).
///
/// # Safety
///
/// `key` must be valid for reads and writes of `len` bytes, and not be
/// accessed by anyone else during the call.
#[no_mangle]
pub unsafe extern "C" fn cake_multisig_deposit_wrapping_key(key: *mut u8, len: usize) -> i64 {
  if key.is_null() || len != 32 {
    return 0;
  }
  let mut copy = Zeroizing::new([0u8; 32]);
  // SAFETY: the caller guarantees `key` is valid for `len` (32) bytes.
  let source = unsafe { core::slice::from_raw_parts_mut(key, len) };
  copy.copy_from_slice(source);
  for byte in source.iter_mut() {
    // SAFETY: `byte` is a valid, exclusive reference into the caller's buffer.
    // A volatile write is not removed by the optimiser.
    unsafe { core::ptr::write_volatile(byte, 0) };
  }
  let token = loop {
    let candidate = i64::try_from(OsRng.next_u64() >> 1).unwrap_or(0);
    if candidate != 0 {
      break candidate;
    }
  };
  let mut pending = PENDING
    .lock()
    .unwrap_or_else(std::sync::PoisonError::into_inner);
  *pending = Some(Pending {
    token,
    key: WrappingKey::from_bytes(copy),
  });
  token
}

/// Wipes a key still waiting to be claimed. Called when the keystore is
/// wiped (for example on the duress PIN), so no copy survives in this slot.
#[no_mangle]
pub extern "C" fn cake_multisig_purge_wrapping_key() {
  let mut pending = PENDING
    .lock()
    .unwrap_or_else(std::sync::PoisonError::into_inner);
  // Dropping the key wipes it (Zeroizing).
  *pending = None;
}

/// Takes the key deposited with `token`, if it is still waiting.
pub(crate) fn claim(token: i64) -> Option<WrappingKey> {
  let mut pending = PENDING
    .lock()
    .unwrap_or_else(std::sync::PoisonError::into_inner);
  match pending.take() {
    Some(waiting) if waiting.token == token && token != 0 => Some(waiting.key),
    // A wrong token leaves the waiting key in place.
    other => {
      *pending = other;
      None
    }
  }
}
