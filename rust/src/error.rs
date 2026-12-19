use thiserror::Error;

/// Why a ceremony step was refused.
///
/// Errors that carry a `participant` name the participant whose message caused
/// the failure, so the caller can show who to exclude before trying again.
/// After any error the ceremony state is dropped: a ceremony never continues
/// past a failure.
#[derive(Clone, PartialEq, Eq, Debug, Error)]
pub enum CeremonyError {
  /// `t` or `n` is outside the limits of [`crate::GroupParams`].
  #[error("invalid group parameters: {0}")]
  InvalidParameters(&'static str),
  /// The roster does not match the parameters, or repeats a key.
  #[error("invalid roster: {0}")]
  InvalidRoster(&'static str),
  /// The local device keys are not the roster entry of the local participant.
  #[error("the local device is not the roster entry of this participant")]
  DeviceNotInRoster,
  /// A participant index is outside `1..=n`.
  #[error("participant {0} is not part of this group")]
  UnknownParticipant(u16),
  /// A message from the local participant, or from an unexpected index, was supplied.
  #[error("unexpected message from participant {0}")]
  UnexpectedParticipant(u16),
  /// A message from a participant is missing.
  #[error("missing message from participant {0}")]
  MissingParticipant(u16),
  /// A message could not be decoded, or had trailing bytes.
  #[error("malformed message from participant {participant}")]
  Malformed {
    /// The sender of the message.
    participant: u16,
  },
  /// A participant's commitments or proof of knowledge are invalid.
  #[error("invalid commitments from participant {participant}")]
  InvalidCommitments {
    /// The sender of the commitments.
    participant: u16,
  },
  /// A secret share sent to the local participant is invalid.
  ///
  /// The library reports the sender. When other participants must adjudicate
  /// the accusation, `blame` holds the serialized proof that lets them decide
  /// whether the sender or the accuser is at fault.
  #[error("invalid secret share from participant {participant}")]
  InvalidShare {
    /// The sender of the share.
    participant: u16,
    /// Serialized `EncryptionKeyProof`, when the library produced one.
    blame: Option<Vec<u8>>,
  },
  /// A view-key contribution does not match its sender's round-1 commitment.
  #[error("invalid view key contribution from participant {participant}")]
  InvalidViewContribution {
    /// The sender of the contribution.
    participant: u16,
  },
  /// A participant's confirmation signature does not verify over the local
  /// transcript hash: it saw a different ceremony, or it is not who the roster
  /// says.
  #[error("confirmation from participant {participant} does not match")]
  ConfirmationInvalid {
    /// The participant whose confirmation failed.
    participant: u16,
  },
  /// Stored keys that do not decode, or do not match their own group.
  #[error("invalid stored keys: {0}")]
  InvalidStoredKeys(&'static str),
  /// The underlying key generation library rejected the input.
  #[error("key generation failed: {0}")]
  Library(String),
}
