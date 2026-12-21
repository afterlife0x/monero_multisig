//! The API exposed to Dart.

pub mod backup;
pub mod ceremony;
pub mod device;
pub mod envelope;
pub mod error;
pub mod node;
pub mod signing;
pub mod storage;
pub mod wallet;

/// Runs once when Dart initialises the library.
#[flutter_rust_bridge::frb(init)]
pub fn init_app() {
  flutter_rust_bridge::setup_default_user_utils();
}

/// A 32-byte session id derived from `parts` under `label`. Group protocols
/// derive their session from fresh values every member contributed, so no
/// single member (not even the coordinator) can make another member sign two
/// different messages in one session.
#[flutter_rust_bridge::frb(sync)]
pub fn derive_session_id(label: String, parts: Vec<Vec<u8>>) -> Vec<u8> {
  use transcript::{RecommendedTranscript, Transcript as _};
  let mut transcript = RecommendedTranscript::new(b"Monero Multisig session id v1");
  transcript.append_message(b"label", label.as_bytes());
  for part in parts {
    transcript.append_message(b"part", part);
  }
  transcript.rng_seed(b"session").to_vec()
}

/// One message per participant, keyed by participant index.
pub struct IndexedBytes {
  /// The participant index.
  pub index: u16,
  /// The message.
  pub bytes: Vec<u8>,
}

pub(crate) fn to_map(
  messages: Vec<IndexedBytes>,
) -> Result<std::collections::BTreeMap<u16, Vec<u8>>, error::MultisigError> {
  let mut map = std::collections::BTreeMap::new();
  for message in messages {
    if map.insert(message.index, message.bytes).is_some() {
      return Err(error::MultisigError::bad_input(
        "two messages for one participant",
      ));
    }
  }
  Ok(map)
}

pub(crate) fn array<const N: usize>(
  bytes: &[u8],
  what: &str,
) -> Result<[u8; N], error::MultisigError> {
  bytes
    .try_into()
    .map_err(|_| error::MultisigError::bad_input(&format!("{what} must be {N} bytes")))
}
