//! Errors as Dart sees them. Messages never contain secret material.

use monero_multisig_core::{
  envelope::{EnvelopeError, InboxError, MessageKind},
  storage::StorageError,
  CeremonyError, KeyError,
};

/// What went wrong, for the app to choose its reaction.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ErrorKind {
  /// The caller passed something malformed.
  BadInput,
  /// A step was called in the wrong state, or after a failure.
  WrongState,
  /// A participant's message was invalid. `participant` names it.
  Participant,
  /// A participant sent two different messages for one slot. `participant`
  /// names it and `detail` holds the proof.
  Equivocation,
  /// An envelope was refused (wrong session, recipient, signature...).
  Envelope,
  /// A stored record could not be opened.
  Storage,
  /// The node failed, or answered something invalid.
  Node,
  /// The wallet cannot pay this: not enough unlocked funds.
  NotEnoughFunds,
  /// Members ended with different views (a confirmation or a signature
  /// share does not verify over this member's data). Someone cheated or a
  /// message was swapped, but nobody is proven at fault: `participant` is
  /// not set.
  Inconsistent,
  /// Any other failure.
  Other,
}

/// The text of every [`ErrorKind::Inconsistent`] error.
pub(crate) const INCONSISTENT: &str = "members saw different data; nobody is proven at fault";

/// An error returned to Dart.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MultisigError {
  /// The category.
  pub kind: ErrorKind,
  /// A description for logs; not secret.
  pub message: String,
  /// The participant at fault, only when proven: by a message it signed, or
  /// by an equivocation proof. Never set from an unauthenticated header.
  pub participant: Option<u16>,
  /// Evidence: an equivocation proof, or the blame proof of an invalid share.
  pub detail: Option<Vec<u8>>,
}

impl MultisigError {
  pub(crate) fn new(kind: ErrorKind, message: String) -> MultisigError {
    MultisigError {
      kind,
      message,
      participant: None,
      detail: None,
    }
  }

  pub(crate) fn bad_input(message: &str) -> MultisigError {
    MultisigError::new(ErrorKind::BadInput, message.to_owned())
  }

  pub(crate) fn wrong_state() -> MultisigError {
    MultisigError::new(
      ErrorKind::WrongState,
      "this step is not valid now".to_owned(),
    )
  }
}

impl From<CeremonyError> for MultisigError {
  fn from(error: CeremonyError) -> MultisigError {
    let message = error.to_string();
    let (kind, participant, detail) = match error {
      CeremonyError::InvalidParameters(_)
      | CeremonyError::InvalidRoster(_)
      | CeremonyError::DeviceNotInRoster
      | CeremonyError::UnknownParticipant(_)
      | CeremonyError::InvalidStoredKeys(_) => (ErrorKind::BadInput, None, None),
      CeremonyError::UnexpectedParticipant(p) | CeremonyError::MissingParticipant(p) => {
        (ErrorKind::Participant, Some(p), None)
      }
      CeremonyError::Malformed { participant }
      | CeremonyError::InvalidCommitments { participant }
      | CeremonyError::InvalidViewContribution { participant } => {
        (ErrorKind::Participant, Some(participant), None)
      }
      // A confirmation that does not verify over this member's transcript
      // only shows that two views differ: whoever caused it, it may not be
      // the member whose confirmation was checked.
      CeremonyError::ConfirmationInvalid { .. } => (ErrorKind::Inconsistent, None, None),
      CeremonyError::InvalidShare { participant, blame } => {
        (ErrorKind::Participant, Some(participant), blame)
      }
      CeremonyError::Library(_) => (ErrorKind::Other, None, None),
    };
    // The core's text names a member; an inconsistency must not.
    let message = if kind == ErrorKind::Inconsistent {
      INCONSISTENT.to_owned()
    } else {
      message
    };
    MultisigError {
      kind,
      message,
      participant,
      detail,
    }
  }
}

impl From<EnvelopeError> for MultisigError {
  /// Never names a participant: an envelope that fails to open proves nothing
  /// about who sent it. Its header is not authenticated, and anyone can
  /// encrypt to a member's public key.
  fn from(error: EnvelopeError) -> MultisigError {
    // Fixed texts: the core's text names the sender or recipient from the
    // unauthenticated header, which a relay or proposer chooses.
    let message = match error {
      EnvelopeError::Malformed => "a malformed envelope",
      EnvelopeError::TooLarge => "an envelope that is too large",
      EnvelopeError::WrongSession => "an envelope for another session",
      EnvelopeError::WrongRecipient(_) => "an envelope addressed to another participant",
      EnvelopeError::UnexpectedSender(_) => "an envelope from an unexpected sender",
      EnvelopeError::WrongScope => "an envelope for another recipient",
      EnvelopeError::DeviceNotInRoster(_) => "this device is not the stated roster entry",
      EnvelopeError::DecryptionFailed => "an envelope that does not decrypt",
      EnvelopeError::SealFailed => "an envelope could not be sealed",
      EnvelopeError::BadSignature { .. } => "an envelope whose signature does not verify",
      EnvelopeError::NotEquivocation => "not an equivocation",
    };
    MultisigError::new(ErrorKind::Envelope, message.to_owned())
  }
}

impl From<InboxError> for MultisigError {
  fn from(error: InboxError) -> MultisigError {
    match error {
      InboxError::Envelope(error) => error.into(),
      InboxError::Equivocation(proof) => {
        let (first, second) = proof.statements();
        let participant = Some(first.sender());
        // A ceremony share carries a view-key contribution in the clear:
        // its statements never leave Rust, not even as evidence.
        if first.kind() == MessageKind::CeremonyShare {
          return MultisigError {
            kind: ErrorKind::Equivocation,
            message: "participant equivocated".to_owned(),
            participant,
            detail: None,
          };
        }
        let (first, second) = (first.to_bytes(), second.to_bytes());
        // u32 length of the first statement, then both statements.
        let mut detail = Vec::with_capacity(4 + first.len() + second.len());
        detail.extend_from_slice(&u32::try_from(first.len()).unwrap_or(u32::MAX).to_le_bytes());
        detail.extend_from_slice(&first);
        detail.extend_from_slice(&second);
        MultisigError {
          kind: ErrorKind::Equivocation,
          message: "participant equivocated".to_owned(),
          participant,
          detail: Some(detail),
        }
      }
    }
  }
}

impl From<StorageError> for MultisigError {
  fn from(error: StorageError) -> MultisigError {
    MultisigError::new(ErrorKind::Storage, error.to_string())
  }
}

impl From<KeyError> for MultisigError {
  fn from(error: KeyError) -> MultisigError {
    MultisigError::new(ErrorKind::BadInput, error.to_string())
  }
}
