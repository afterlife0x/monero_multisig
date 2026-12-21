//! Signed and encrypted messages between members (`docs/multisig.md` §3).

use flutter_rust_bridge::frb;

use monero_multisig_core::envelope::{self, Delivery, Inbox, MessageKind};

use super::{
  array,
  device::{DeviceKeysHandle, RosterHandle},
  error::MultisigError,
};

/// What a message carries.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
  /// Ceremony round 1, broadcast.
  CeremonyCommitments,
  /// Ceremony round 2, to one recipient.
  CeremonyShare,
  /// Ceremony confirmation, broadcast.
  CeremonyConfirmation,
  /// A transaction proposal, broadcast.
  SigningProposal,
  /// A signer's preprocess, broadcast.
  SigningPreprocess,
  /// A signer's share, broadcast.
  SigningShare,
  /// A member's commit to the finished group, broadcast.
  CeremonyCommit,
}

impl From<Kind> for MessageKind {
  fn from(kind: Kind) -> MessageKind {
    match kind {
      Kind::CeremonyCommitments => MessageKind::CeremonyCommitments,
      Kind::CeremonyShare => MessageKind::CeremonyShare,
      Kind::CeremonyConfirmation => MessageKind::CeremonyConfirmation,
      Kind::SigningProposal => MessageKind::SigningProposal,
      Kind::SigningPreprocess => MessageKind::SigningPreprocess,
      Kind::SigningShare => MessageKind::SigningShare,
      Kind::CeremonyCommit => MessageKind::CeremonyCommit,
    }
  }
}

impl From<MessageKind> for Kind {
  fn from(kind: MessageKind) -> Kind {
    match kind {
      MessageKind::CeremonyCommitments => Kind::CeremonyCommitments,
      MessageKind::CeremonyShare => Kind::CeremonyShare,
      MessageKind::CeremonyConfirmation => Kind::CeremonyConfirmation,
      MessageKind::SigningProposal => Kind::SigningProposal,
      MessageKind::SigningPreprocess => Kind::SigningPreprocess,
      MessageKind::SigningShare => Kind::SigningShare,
      MessageKind::CeremonyCommit => Kind::CeremonyCommit,
    }
  }
}

/// Signs `payload` as participant `sender` and encrypts it to `recipient`.
///
/// Ceremony shares are refused: [`super::ceremony::DkgSession`] seals them
/// itself, so their secret content never reaches Dart.
#[allow(clippy::too_many_arguments)] // Mirrors `envelope::seal`.
pub fn seal(
  device: &DeviceKeysHandle,
  roster: &RosterHandle,
  session: Vec<u8>,
  kind: Kind,
  sender: u16,
  recipient: u16,
  sequence: u32,
  payload: Vec<u8>,
) -> Result<Vec<u8>, MultisigError> {
  if kind == Kind::CeremonyShare {
    return Err(MultisigError::bad_input(
      "ceremony shares are sealed by the ceremony",
    ));
  }
  Ok(envelope::seal(
    &device.0,
    &roster.roster,
    array(&session, "session")?,
    kind.into(),
    sender,
    recipient,
    sequence,
    payload,
  )?)
}

/// A verified message.
pub struct Received {
  /// What it carries.
  pub kind: Kind,
  /// Who signed it.
  pub sender: u16,
  /// The recipient it was signed for, or 0 for a broadcast.
  pub scope: u16,
  /// The sender's sequence number.
  pub sequence: u32,
  /// The content.
  pub payload: Vec<u8>,
  /// True if the same message had already been received.
  pub duplicate: bool,
}

/// The messages received in one session. A second, different message for the
/// same slot is refused as equivocation, with the proof.
#[frb(opaque)]
pub struct InboxHandle {
  session: [u8; 32],
  inbox: Inbox,
}

impl InboxHandle {
  /// An empty inbox for `session`.
  #[frb(sync)]
  pub fn new(session: Vec<u8>) -> Result<InboxHandle, MultisigError> {
    let session = array(&session, "session")?;
    Ok(InboxHandle {
      session,
      inbox: Inbox::new(session),
    })
  }

  /// Decrypts and verifies an envelope addressed to participant `me`, and
  /// records it.
  ///
  /// Ceremony shares are refused without returning their content: pass them
  /// to [`super::ceremony::DkgSession::receive_shares`] unopened.
  pub fn receive(
    &mut self,
    device: &DeviceKeysHandle,
    roster: &RosterHandle,
    me: u16,
    envelope: Vec<u8>,
  ) -> Result<Received, MultisigError> {
    let statement = envelope::open(&device.0, &roster.roster, me, self.session, &envelope)?;
    if statement.kind() == MessageKind::CeremonyShare {
      return Err(MultisigError::bad_input(
        "ceremony shares are opened by the ceremony",
      ));
    }
    let received = Received {
      kind: statement.kind().into(),
      sender: statement.sender(),
      scope: statement.scope(),
      sequence: statement.sequence(),
      payload: statement.payload().to_vec(),
      duplicate: false,
    };
    let delivery = self.inbox.deliver(statement)?;
    Ok(Received {
      duplicate: delivery == Delivery::Duplicate,
      ..received
    })
  }
}

/// What an envelope's header says. Not authenticated: only for forwarding an
/// envelope to its recipient. Who sent it and what it says is only known once
/// the recipient opens it.
pub struct EnvelopeRoute {
  /// The session it claims.
  pub session: Vec<u8>,
  /// The kind it claims.
  pub kind: Kind,
  /// The sender it claims.
  pub sender: u16,
  /// The participant it is encrypted to.
  pub recipient: u16,
  /// The sequence number it claims.
  pub sequence: u32,
}

/// Reads an envelope's header without opening it, to forward it.
#[frb(sync)]
pub fn route(envelope: Vec<u8>) -> Result<EnvelopeRoute, MultisigError> {
  let route = envelope::route(&envelope)?;
  Ok(EnvelopeRoute {
    session: route.session.to_vec(),
    kind: route.kind.into(),
    sender: route.sender,
    recipient: route.recipient,
    sequence: route.sequence,
  })
}
