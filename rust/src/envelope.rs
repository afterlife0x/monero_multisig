//! Authenticated, encrypted envelopes for every protocol message
//! (`docs/multisig.md` §3).
//!
//! A message is first a [`Statement`]: the payload and its context (session,
//! kind, sender, scope, sequence), signed with the sender's identity key. The
//! statement is then encrypted to one recipient with HPKE (RFC 9180) in base
//! mode, suite [`SUITE_XWING_SHA256_CHACHA20POLY1305`]:
//!
//! - KEM: X-Wing, ML-KEM-768 + X25519 (`0x647A`), so recorded traffic stays
//!   confidential against a future quantum adversary as long as either
//!   component holds;
//! - KDF: HKDF-SHA256 (`0x0001`);
//! - AEAD: ChaCha20-Poly1305 (`0x0003`).
//!
//! The cleartext header is the HPKE associated data, so it cannot be changed
//! without the recipient noticing. Relays therefore see the header, the sizes
//! and nothing else.
//!
//! Signing before encrypting keeps the signature away from relays and lets a
//! recipient show the statement to other members. That is what makes
//! equivocation provable ([`EquivocationProof`]). A unicast statement names its
//! recipient inside the signature (its *scope*), so a recipient cannot forward
//! it to someone else as if it had been sent to them (the "surreptitious
//! forwarding" of sign-then-encrypt). A broadcast statement has scope `0` and
//! may be forwarded among members.
//!
//! ## Wire format, version 1
//!
//! | Bytes | Field |
//! |---|---|
//! | 4 | magic `CKME` |
//! | 1 | version, `1` |
//! | 1 | suite, `1` |
//! | 32 | session |
//! | 1 | kind |
//! | 2 | sender, little endian |
//! | 2 | recipient, little endian |
//! | 4 | sequence, little endian |
//! | 1120 | X-Wing encapsulated key |
//! | rest | ChaCha20-Poly1305 ciphertext of `signature (64) ‖ payload`, with its 16-byte tag |

use std::collections::{btree_map::Entry, BTreeMap};

use hpke::{
  aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::XWing, Deserializable as _, OpModeR, OpModeS,
  Serializable as _,
};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::{DeviceKeys, IdentitySignature, Roster};

/// HPKE base mode with X-Wing, HKDF-SHA256 and ChaCha20-Poly1305.
pub const SUITE_XWING_SHA256_CHACHA20POLY1305: u8 = 1;

/// The largest payload an envelope may carry.
pub const MAX_PAYLOAD: usize = 256 * 1024;

const MAGIC: [u8; 4] = *b"CKME";
const VERSION: u8 = 1;
const HEADER_LEN: usize = 4 + 1 + 1 + 32 + 1 + 2 + 2 + 4;
const ENCAPSULATED_KEY_LEN: usize = 1120;
const SIGNATURE_LEN: usize = 64;
const TAG_LEN: usize = 16;
/// Bytes an envelope adds to its payload.
pub const ENVELOPE_OVERHEAD: usize = HEADER_LEN + ENCAPSULATED_KEY_LEN + SIGNATURE_LEN + TAG_LEN;

const HPKE_INFO: &[u8] = b"monero-multisig/envelope/v1";
/// Every protocol sends one statement per (session, kind, sender, scope):
/// the sequence is always 0. Any other value is refused, so a sender cannot
/// use it to send a second, different statement without being caught as
/// equivocating, or to fill a recipient's inbox.
pub const SEQUENCE: u32 = 0;
const STATEMENT_DOMAIN: &[u8] = b"monero-multisig/statement/v1";

/// Why an envelope or statement was refused.
#[derive(Clone, PartialEq, Eq, Debug, Error)]
pub enum EnvelopeError {
  /// Not an envelope or statement of a supported format.
  #[error("malformed envelope")]
  Malformed,
  /// The payload exceeds [`MAX_PAYLOAD`].
  #[error("payload too large")]
  TooLarge,
  /// The envelope belongs to another session.
  #[error("envelope for another session")]
  WrongSession,
  /// The envelope is addressed to another participant.
  #[error("envelope addressed to participant {0}")]
  WrongRecipient(u16),
  /// The sender is not a member, or is the local participant.
  #[error("unexpected sender {0}")]
  UnexpectedSender(u16),
  /// A unicast statement sealed to someone other than the recipient it names.
  #[error("statement scope does not match its recipient")]
  WrongScope,
  /// The local device keys are not the roster entry of the stated
  /// participant.
  #[error("the local device is not participant {0} of the roster")]
  DeviceNotInRoster(u16),
  /// The envelope does not decrypt with the local key: it was modified, or
  /// encrypted to another key.
  #[error("envelope does not decrypt")]
  DecryptionFailed,
  /// Encryption failed in the HPKE library.
  #[error("envelope could not be sealed")]
  SealFailed,
  /// The statement signature does not verify under the sender's identity.
  #[error("invalid signature from participant {sender}")]
  BadSignature {
    /// The claimed sender.
    sender: u16,
  },
  /// Two statements do not prove equivocation.
  #[error("not an equivocation")]
  NotEquivocation,
}

/// The protocol messages that travel in envelopes.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum MessageKind {
  /// Ceremony round 1, sent to everyone.
  CeremonyCommitments,
  /// Ceremony round 2, sent to one participant.
  CeremonyShare,
  /// Ceremony confirmation, sent to everyone.
  CeremonyConfirmation,
  /// A transaction proposal, sent to every member.
  SigningProposal,
  /// A signer's first-round message for a proposal. Signed by its identity,
  /// it is also that member's receipt of approval.
  SigningPreprocess,
  /// A signer's signature share, sent to the other signers.
  SigningShare,
  /// A member's commit to a finished group: its signature over the
  /// transcript hash, sent once it holds its keys.
  CeremonyCommit,
}

impl MessageKind {
  /// Whether every member receives the same statement.
  #[must_use]
  pub fn is_broadcast(self) -> bool {
    match self {
      MessageKind::CeremonyCommitments
      | MessageKind::CeremonyConfirmation
      | MessageKind::SigningProposal
      | MessageKind::SigningPreprocess
      | MessageKind::SigningShare
      | MessageKind::CeremonyCommit => true,
      MessageKind::CeremonyShare => false,
    }
  }

  fn to_byte(self) -> u8 {
    match self {
      MessageKind::CeremonyCommitments => 1,
      MessageKind::CeremonyShare => 2,
      MessageKind::CeremonyConfirmation => 3,
      MessageKind::SigningProposal => 4,
      MessageKind::SigningPreprocess => 5,
      MessageKind::SigningShare => 6,
      MessageKind::CeremonyCommit => 7,
    }
  }

  fn from_byte(byte: u8) -> Option<MessageKind> {
    match byte {
      1 => Some(MessageKind::CeremonyCommitments),
      2 => Some(MessageKind::CeremonyShare),
      3 => Some(MessageKind::CeremonyConfirmation),
      4 => Some(MessageKind::SigningProposal),
      5 => Some(MessageKind::SigningPreprocess),
      6 => Some(MessageKind::SigningShare),
      7 => Some(MessageKind::CeremonyCommit),
      _ => None,
    }
  }
}

/// A payload as signed by its sender, with everything that gives it meaning.
///
/// The payload may be secret (a ceremony share carries a view-key
/// contribution in the clear), so it is wiped on drop and left out of
/// `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct Statement {
  session: [u8; 32],
  kind: MessageKind,
  sender: u16,
  scope: u16,
  sequence: u32,
  payload: Vec<u8>,
  signature: IdentitySignature,
}

impl Drop for Statement {
  fn drop(&mut self) {
    self.payload.zeroize();
  }
}

impl core::fmt::Debug for Statement {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("Statement")
      .field("kind", &self.kind)
      .field("sender", &self.sender)
      .field("scope", &self.scope)
      .field("sequence", &self.sequence)
      .field("payload_len", &self.payload.len())
      .finish_non_exhaustive()
  }
}

impl Statement {
  /// Signs `payload` as participant `sender`. `recipient` is bound into a
  /// unicast statement and ignored for a broadcast one.
  ///
  /// # Errors
  ///
  /// - [`EnvelopeError::DeviceNotInRoster`] if `device` is not `sender`.
  /// - [`EnvelopeError::UnexpectedSender`] if a unicast recipient is not
  ///   another member.
  /// - [`EnvelopeError::TooLarge`] for payloads above [`MAX_PAYLOAD`].
  #[allow(clippy::too_many_arguments)]
  pub fn sign(
    device: &DeviceKeys,
    roster: &Roster,
    session: [u8; 32],
    kind: MessageKind,
    sender: u16,
    recipient: u16,
    sequence: u32,
    payload: Vec<u8>,
  ) -> Result<Statement, EnvelopeError> {
    if roster.member(sender) != Some(device.public()) {
      return Err(EnvelopeError::DeviceNotInRoster(sender));
    }
    if sequence != SEQUENCE {
      return Err(EnvelopeError::Malformed);
    }
    if payload.len() > MAX_PAYLOAD {
      return Err(EnvelopeError::TooLarge);
    }
    let scope = if kind.is_broadcast() {
      0
    } else {
      if recipient == sender || roster.member(recipient).is_none() {
        return Err(EnvelopeError::UnexpectedSender(recipient));
      }
      recipient
    };
    let unsigned = Unsigned {
      session: &session,
      kind,
      sender,
      scope,
      sequence,
      payload: &payload,
    };
    let signature = device
      .identity()
      .sign(STATEMENT_DOMAIN, &unsigned.encode())
      .map_err(|_| EnvelopeError::TooLarge)?;
    Ok(Statement {
      session,
      kind,
      sender,
      scope,
      sequence,
      payload,
      signature,
    })
  }

  /// Checks the signature under the sender's roster identity.
  ///
  /// # Errors
  ///
  /// [`EnvelopeError::UnexpectedSender`] if the sender is not a member, and
  /// [`EnvelopeError::BadSignature`] if the signature does not verify.
  pub fn verify(&self, roster: &Roster) -> Result<(), EnvelopeError> {
    let member = roster
      .member(self.sender)
      .ok_or(EnvelopeError::UnexpectedSender(self.sender))?;
    if member
      .identity()
      .verify(STATEMENT_DOMAIN, &self.unsigned().encode(), &self.signature)
    {
      Ok(())
    } else {
      Err(EnvelopeError::BadSignature {
        sender: self.sender,
      })
    }
  }

  /// The session the statement belongs to.
  #[must_use]
  pub fn session(&self) -> [u8; 32] {
    self.session
  }

  /// The message kind.
  #[must_use]
  pub fn kind(&self) -> MessageKind {
    self.kind
  }

  /// The participant who signed it.
  #[must_use]
  pub fn sender(&self) -> u16 {
    self.sender
  }

  /// The named recipient of a unicast statement, or `0` for a broadcast one.
  #[must_use]
  pub fn scope(&self) -> u16 {
    self.scope
  }

  /// The sender's sequence number for this kind.
  #[must_use]
  pub fn sequence(&self) -> u32 {
    self.sequence
  }

  /// The signed payload.
  #[must_use]
  pub fn payload(&self) -> &[u8] {
    &self.payload
  }

  /// The statement with its signature, so it can be shown to others as
  /// evidence.
  #[must_use]
  pub fn to_bytes(&self) -> Vec<u8> {
    let mut bytes = self.unsigned().encode();
    bytes.extend_from_slice(&self.signature.to_bytes());
    bytes
  }

  /// Decodes [`Statement::to_bytes`]. The signature is not checked; call
  /// [`Statement::verify`].
  ///
  /// # Errors
  ///
  /// [`EnvelopeError::Malformed`] or [`EnvelopeError::TooLarge`].
  pub fn from_bytes(bytes: &[u8]) -> Result<Statement, EnvelopeError> {
    const FIXED: usize = 1 + 32 + 1 + 2 + 2 + 4 + 4;
    if bytes.len() < FIXED + SIGNATURE_LEN || bytes[0] != VERSION {
      return Err(EnvelopeError::Malformed);
    }
    let session: [u8; 32] = bytes[1..33]
      .try_into()
      .map_err(|_| EnvelopeError::Malformed)?;
    let kind = MessageKind::from_byte(bytes[33]).ok_or(EnvelopeError::Malformed)?;
    let sender = u16::from_le_bytes([bytes[34], bytes[35]]);
    let scope = u16::from_le_bytes([bytes[36], bytes[37]]);
    let sequence = u32::from_le_bytes([bytes[38], bytes[39], bytes[40], bytes[41]]);
    let length = usize::try_from(u32::from_le_bytes([
      bytes[42], bytes[43], bytes[44], bytes[45],
    ]))
    .map_err(|_| EnvelopeError::TooLarge)?;
    if length > MAX_PAYLOAD {
      return Err(EnvelopeError::TooLarge);
    }
    if bytes.len() != FIXED + length + SIGNATURE_LEN {
      return Err(EnvelopeError::Malformed);
    }
    if kind.is_broadcast() != (scope == 0) {
      return Err(EnvelopeError::WrongScope);
    }
    let payload = bytes[FIXED..FIXED + length].to_vec();
    let signature: [u8; SIGNATURE_LEN] = bytes[FIXED + length..]
      .try_into()
      .map_err(|_| EnvelopeError::Malformed)?;
    Ok(Statement {
      session,
      kind,
      sender,
      scope,
      sequence,
      payload,
      signature: IdentitySignature::from_bytes(&signature),
    })
  }

  fn unsigned(&self) -> Unsigned<'_> {
    Unsigned {
      session: &self.session,
      kind: self.kind,
      sender: self.sender,
      scope: self.scope,
      sequence: self.sequence,
      payload: &self.payload,
    }
  }

  /// The slot a sender may fill only once.
  fn slot(&self) -> (MessageKind, u16, u16, u32) {
    (self.kind, self.sender, self.scope, self.sequence)
  }
}

/// The signed bytes: `version ‖ session ‖ kind ‖ sender ‖ scope ‖ sequence ‖
/// length ‖ payload`, every integer little endian.
struct Unsigned<'a> {
  session: &'a [u8; 32],
  kind: MessageKind,
  sender: u16,
  scope: u16,
  sequence: u32,
  payload: &'a [u8],
}

impl Unsigned<'_> {
  fn encode(&self) -> Vec<u8> {
    // Payloads are at most `MAX_PAYLOAD` bytes, which fits in a u32.
    let length = u32::try_from(self.payload.len()).unwrap_or(u32::MAX);
    let mut bytes = Vec::with_capacity(46 + self.payload.len());
    bytes.push(VERSION);
    bytes.extend_from_slice(self.session);
    bytes.push(self.kind.to_byte());
    bytes.extend_from_slice(&self.sender.to_le_bytes());
    bytes.extend_from_slice(&self.scope.to_le_bytes());
    bytes.extend_from_slice(&self.sequence.to_le_bytes());
    bytes.extend_from_slice(&length.to_le_bytes());
    bytes.extend_from_slice(self.payload);
    bytes
  }
}

/// Signs `payload` as `sender` and encrypts it to `recipient`.
///
/// # Errors
///
/// See [`Statement::sign`] and [`seal_statement`].
#[allow(clippy::too_many_arguments)]
pub fn seal(
  device: &DeviceKeys,
  roster: &Roster,
  session: [u8; 32],
  kind: MessageKind,
  sender: u16,
  recipient: u16,
  sequence: u32,
  payload: Vec<u8>,
) -> Result<Vec<u8>, EnvelopeError> {
  let statement = Statement::sign(
    device, roster, session, kind, sender, recipient, sequence, payload,
  )?;
  seal_statement(&statement, roster, recipient)
}

/// Encrypts an existing statement to `recipient`: to send it, or to forward a
/// broadcast statement as evidence.
///
/// # Errors
///
/// - [`EnvelopeError::WrongScope`] if a unicast statement names another
///   recipient.
/// - [`EnvelopeError::UnexpectedSender`] if `recipient` is not another member.
/// - [`EnvelopeError::SealFailed`] if HPKE fails.
pub fn seal_statement(
  statement: &Statement,
  roster: &Roster,
  recipient: u16,
) -> Result<Vec<u8>, EnvelopeError> {
  if !statement.kind.is_broadcast() && statement.scope != recipient {
    return Err(EnvelopeError::WrongScope);
  }
  if recipient == statement.sender {
    return Err(EnvelopeError::UnexpectedSender(recipient));
  }
  let member = roster
    .member(recipient)
    .ok_or(EnvelopeError::UnexpectedSender(recipient))?;

  let header = header(statement, recipient);
  let mut plaintext = Zeroizing::new(Vec::with_capacity(SIGNATURE_LEN + statement.payload.len()));
  plaintext.extend_from_slice(&statement.signature.to_bytes());
  plaintext.extend_from_slice(&statement.payload);

  let (encapsulated, ciphertext) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, XWing>(
    &OpModeS::Base,
    member.encryption().hpke(),
    HPKE_INFO,
    &plaintext,
    &header,
  )
  .map_err(|_| EnvelopeError::SealFailed)?;

  let mut envelope = Vec::with_capacity(ENVELOPE_OVERHEAD + statement.payload.len());
  envelope.extend_from_slice(&header);
  envelope.extend_from_slice(&encapsulated.to_bytes());
  envelope.extend_from_slice(&ciphertext);
  Ok(envelope)
}

/// Decrypts an envelope addressed to participant `me` of `session` and
/// verifies its statement.
///
/// # Errors
///
/// Any [`EnvelopeError`] except [`EnvelopeError::SealFailed`] and
/// [`EnvelopeError::NotEquivocation`]. Nothing from a refused envelope is
/// returned.
pub fn open(
  device: &DeviceKeys,
  roster: &Roster,
  me: u16,
  session: [u8; 32],
  envelope: &[u8],
) -> Result<Statement, EnvelopeError> {
  if roster.member(me) != Some(device.public()) {
    return Err(EnvelopeError::DeviceNotInRoster(me));
  }
  let Route {
    session: claimed_session,
    kind,
    sender,
    recipient,
    sequence,
  } = route(envelope)?;
  // The header is the associated data of the encryption.
  let (header, rest) = envelope.split_at(HEADER_LEN);
  if claimed_session != session {
    return Err(EnvelopeError::WrongSession);
  }
  if recipient != me {
    return Err(EnvelopeError::WrongRecipient(recipient));
  }
  if sender == me || roster.member(sender).is_none() {
    return Err(EnvelopeError::UnexpectedSender(sender));
  }
  if sequence != SEQUENCE {
    return Err(EnvelopeError::Malformed);
  }

  let (encapsulated, ciphertext) = rest.split_at(ENCAPSULATED_KEY_LEN);
  let encapsulated = <XWing as hpke::Kem>::EncappedKey::from_bytes(encapsulated)
    .map_err(|_| EnvelopeError::Malformed)?;
  let plaintext = Zeroizing::new(
    hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, XWing>(
      &OpModeR::Base,
      device.decryption(),
      &encapsulated,
      HPKE_INFO,
      ciphertext,
      header,
    )
    .map_err(|_| EnvelopeError::DecryptionFailed)?,
  );
  let signature: [u8; SIGNATURE_LEN] = plaintext
    .get(..SIGNATURE_LEN)
    .and_then(|bytes| bytes.try_into().ok())
    .ok_or(EnvelopeError::Malformed)?;

  let statement = Statement {
    session,
    kind,
    sender,
    scope: if kind.is_broadcast() { 0 } else { me },
    sequence,
    payload: plaintext[SIGNATURE_LEN..].to_vec(),
    signature: IdentitySignature::from_bytes(&signature),
  };
  statement.verify(roster)?;
  Ok(statement)
}

/// What an envelope's header says, before anything is checked.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Route {
  /// The session it claims.
  pub session: [u8; 32],
  /// The kind it claims.
  pub kind: MessageKind,
  /// The sender it claims.
  pub sender: u16,
  /// The participant it is encrypted to.
  pub recipient: u16,
  /// The sequence number it claims.
  pub sequence: u32,
}

/// Reads an envelope's header without decrypting or verifying anything, so a
/// relay or coordinator can forward it to its recipient.
///
/// Nothing here is authenticated: anyone can write any header. Only [`open`]
/// establishes who sent an envelope and what it says. Never act on a route
/// other than to deliver the envelope.
///
/// # Errors
///
/// [`EnvelopeError::Malformed`] or [`EnvelopeError::TooLarge`] for bytes that
/// are not an envelope of this format.
pub fn route(envelope: &[u8]) -> Result<Route, EnvelopeError> {
  if envelope.len() < ENVELOPE_OVERHEAD {
    return Err(EnvelopeError::Malformed);
  }
  if envelope.len() > ENVELOPE_OVERHEAD + MAX_PAYLOAD {
    return Err(EnvelopeError::TooLarge);
  }
  let header = &envelope[..HEADER_LEN];
  if header[0..4] != MAGIC
    || header[4] != VERSION
    || header[5] != SUITE_XWING_SHA256_CHACHA20POLY1305
  {
    return Err(EnvelopeError::Malformed);
  }
  let mut session = [0u8; 32];
  session.copy_from_slice(&header[6..38]);
  Ok(Route {
    session,
    kind: MessageKind::from_byte(header[38]).ok_or(EnvelopeError::Malformed)?,
    sender: u16::from_le_bytes([header[39], header[40]]),
    recipient: u16::from_le_bytes([header[41], header[42]]),
    sequence: u32::from_le_bytes([header[43], header[44], header[45], header[46]]),
  })
}

fn header(statement: &Statement, recipient: u16) -> [u8; HEADER_LEN] {
  let mut header = [0; HEADER_LEN];
  header[0..4].copy_from_slice(&MAGIC);
  header[4] = VERSION;
  header[5] = SUITE_XWING_SHA256_CHACHA20POLY1305;
  header[6..38].copy_from_slice(&statement.session);
  header[38] = statement.kind.to_byte();
  header[39..41].copy_from_slice(&statement.sender.to_le_bytes());
  header[41..43].copy_from_slice(&recipient.to_le_bytes());
  header[43..47].copy_from_slice(&statement.sequence.to_le_bytes());
  header
}

/// Proof that a member signed two different payloads for the same slot
/// (session, kind, sender, scope, sequence). Anyone holding the roster can
/// check it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct EquivocationProof {
  first: Statement,
  second: Statement,
}

impl EquivocationProof {
  /// Builds a proof from two statements of the same slot with different
  /// payloads. Signatures are checked by [`EquivocationProof::verify`].
  ///
  /// # Errors
  ///
  /// [`EnvelopeError::NotEquivocation`] if the slots differ or the payloads
  /// are equal.
  pub fn new(first: Statement, second: Statement) -> Result<EquivocationProof, EnvelopeError> {
    if first.session != second.session
      || first.slot() != second.slot()
      || first.payload == second.payload
    {
      return Err(EnvelopeError::NotEquivocation);
    }
    Ok(EquivocationProof { first, second })
  }

  /// Verifies both signatures and returns the equivocating participant.
  ///
  /// # Errors
  ///
  /// [`EnvelopeError::NotEquivocation`] or a signature error.
  pub fn verify(&self, roster: &Roster) -> Result<u16, EnvelopeError> {
    if self.first.session != self.second.session
      || self.first.slot() != self.second.slot()
      || self.first.payload == self.second.payload
    {
      return Err(EnvelopeError::NotEquivocation);
    }
    self.first.verify(roster)?;
    self.second.verify(roster)?;
    Ok(self.first.sender)
  }

  /// The two conflicting statements.
  #[must_use]
  pub fn statements(&self) -> (&Statement, &Statement) {
    (&self.first, &self.second)
  }
}

/// What [`Inbox::deliver`] did with a statement.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Delivery {
  /// First statement for its slot.
  New,
  /// The same statement was already delivered: a replay or a duplicate.
  Duplicate,
}

/// The statements received in one session, one per slot. A second, different
/// statement for a slot is equivocation.
#[derive(Debug)]
pub struct Inbox {
  session: [u8; 32],
  received: BTreeMap<(MessageKind, u16, u16, u32), Statement>,
}

impl Inbox {
  /// An empty inbox for `session`.
  #[must_use]
  pub fn new(session: [u8; 32]) -> Inbox {
    Inbox {
      session,
      received: BTreeMap::new(),
    }
  }

  /// Records a statement that was already verified (by [`open`] or
  /// [`Statement::verify`]).
  ///
  /// A second statement with the same payload is a duplicate, even if its
  /// signature differs: Ed25519 signing is only deterministic if the signer
  /// chooses so, and the content is what matters.
  ///
  /// # Errors
  ///
  /// [`InboxError::Envelope`] with [`EnvelopeError::WrongSession`] for another
  /// session, or [`InboxError::Equivocation`] if the slot already holds a
  /// different payload.
  pub fn deliver(&mut self, statement: Statement) -> Result<Delivery, InboxError> {
    if statement.session != self.session {
      return Err(InboxError::Envelope(EnvelopeError::WrongSession));
    }
    match self.received.entry(statement.slot()) {
      Entry::Vacant(entry) => {
        entry.insert(statement);
        Ok(Delivery::New)
      }
      Entry::Occupied(entry) if entry.get().payload == statement.payload => Ok(Delivery::Duplicate),
      Entry::Occupied(entry) => Err(InboxError::Equivocation(Box::new(
        EquivocationProof::new(entry.get().clone(), statement).map_err(InboxError::Envelope)?,
      ))),
    }
  }

  /// The statement delivered for a slot, if any.
  #[must_use]
  pub fn get(
    &self,
    kind: MessageKind,
    sender: u16,
    scope: u16,
    sequence: u32,
  ) -> Option<&Statement> {
    self.received.get(&(kind, sender, scope, sequence))
  }
}

/// Why [`Inbox::deliver`] refused a statement.
#[derive(Clone, PartialEq, Eq, Debug, Error)]
pub enum InboxError {
  /// The statement does not belong to this inbox.
  #[error(transparent)]
  Envelope(EnvelopeError),
  /// The sender equivocated; the proof names it.
  #[error("participant equivocated")]
  Equivocation(Box<EquivocationProof>),
}
