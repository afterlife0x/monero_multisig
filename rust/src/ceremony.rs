//! Group creation: `PedPoP` key generation and the group's view key, followed
//! by a signed transcript confirmation.
//!
//! Each participant calls [`start`] and then feeds every state the messages of
//! the previous round. Each state consumes itself, so a step can be neither
//! skipped nor repeated, and the keys are only released by
//! [`AwaitingConfirmations::complete`].
//!
//! For participant `i` of `n`:
//!
//! 1. All participants agree on the [`GroupParams`], the [`Roster`] of pinned
//!    member keys and a random session id. The `PedPoP` context is derived from
//!    the three, so every proof of knowledge is bound to this exact group.
//! 2. Round 1, to everyone: the `PedPoP` commitments, proof of knowledge and
//!    encryption key (`dkg-pedpop`), followed by `V_i = v_i·G`, a commitment to
//!    a random contribution `v_i` to the group's private view key.
//! 3. Round 2, to each other participant: its `PedPoP` secret share, encrypted
//!    to that participant's round-1 key, followed by `v_i` itself. Every
//!    contribution is checked against its round-1 commitment. Committing first
//!    means nobody can choose a contribution after seeing the others.
//! 4. `i` computes its key share and the private view key `v = Σ v_i`, and
//!    signs, with its identity key, one hash of the whole ceremony: parameters,
//!    context, roster, every round-1 message as received, the group key, every
//!    verification share and the public view key.
//! 5. `i` verifies every other participant's signature over its own hash.
//!
//! Step 5 is the confirmation that `dkg-pedpop` leaves to its caller
//! (`BlameMachine::complete`). It makes the ceremony fail when a participant or
//! a relay sent different round-1 messages to different participants, and it
//! binds the result to the identities in the roster.
//!
//! Round-2 messages carry secrets in the clear (`v_i`), and every message must
//! be authenticated: all of them must travel inside envelopes
//! ([`crate::envelope`]).
//!
//! Every member learns the private view key: that is what lets every member
//! see the group's incoming funds (`docs/multisig.md` §4).

use core::fmt;
use std::collections::{BTreeMap, HashMap};

use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use ciphersuite::{
  group::{ff::Field as _, ff::PrimeField as _, Group as _, GroupEncoding as _},
  Ciphersuite,
};
use dkg::ThresholdKeys;
use dkg_pedpop::{
  Commitments, EncryptedMessage, EncryptionKeyMessage, KeyGenMachine, KeyMachine, PedPoPError,
  SecretShare, SecretShareMachine,
};
use transcript::{RecommendedTranscript, Transcript as _};

use crate::{CeremonyError, DeviceKeys, Ed25519, GroupParams, IdentitySignature, Roster};

const CONTEXT_TRANSCRIPT: &[u8] = b"Monero Multisig DKG context v1";
const CONFIRMATION_TRANSCRIPT: &[u8] = b"Monero Multisig DKG confirmation v1";
const CONFIRMATION_DOMAIN: &[u8] = b"monero-multisig/dkg-confirmation/v1";
const COMMIT_DOMAIN: &[u8] = b"monero-multisig/dkg-commit/v1";

/// Length of the view-key part appended to round-1 (a point) and round-2 (a
/// scalar) messages.
const VIEW_PART_LEN: usize = 32;

type Scalar = <Ed25519 as Ciphersuite>::F;
type Point = <Ed25519 as Ciphersuite>::G;
type Round1Message = EncryptionKeyMessage<Ed25519, Commitments<Ed25519>>;
type Round2Message = EncryptedMessage<Ed25519, SecretShare<Scalar>>;

/// A new random session id. Whoever starts the ceremony picks it once and
/// sends it, with the parameters and the roster, to every participant.
#[must_use]
pub fn new_session_id<R: RngCore + CryptoRng>(rng: &mut R) -> [u8; 32] {
  let mut id = [0; 32];
  rng.fill_bytes(&mut id);
  id
}

/// Starts the ceremony as participant `me`.
///
/// Returns the first state and this participant's round-1 message, to send to
/// every other participant.
///
/// # Errors
///
/// - [`CeremonyError::InvalidRoster`] if the roster does not match `params`.
/// - [`CeremonyError::UnknownParticipant`] if `me` is not in `1..=n`.
/// - [`CeremonyError::DeviceNotInRoster`] if `device` is not the roster entry
///   of `me`.
pub fn start<R: RngCore + CryptoRng>(
  params: GroupParams,
  roster: Roster,
  me: u16,
  session_id: [u8; 32],
  device: &DeviceKeys,
  rng: &mut R,
) -> Result<(AwaitingCommitments, Vec<u8>), CeremonyError> {
  if roster.members().len() != usize::from(params.participants()) {
    return Err(CeremonyError::InvalidRoster(
      "the roster does not match the parameters",
    ));
  }
  let participant = params.participant(me)?;
  check_device(&roster, me, device)?;
  let context = derive_context(params, &roster, &session_id);
  let (machine, message) =
    KeyGenMachine::<Ed25519>::new(params.threshold_params(participant)?, context)
      .generate_coefficients(rng);

  let view_contribution = Zeroizing::new(<Ed25519 as Ciphersuite>::random_nonzero_F(rng));
  let view_commitment = Ed25519::generator() * *view_contribution;

  let mut own_round1 = message.serialize();
  own_round1.extend_from_slice(&view_commitment.to_bytes());
  let state = AwaitingCommitments {
    params,
    roster,
    me,
    context,
    machine,
    view_contribution,
    own_round1: own_round1.clone(),
  };
  Ok((state, own_round1))
}

/// Waiting for the round-1 message of every other participant.
pub struct AwaitingCommitments {
  params: GroupParams,
  roster: Roster,
  me: u16,
  context: [u8; 32],
  machine: SecretShareMachine<Ed25519>,
  view_contribution: Zeroizing<Scalar>,
  own_round1: Vec<u8>,
}

impl AwaitingCommitments {
  /// Takes the round-1 messages of all other participants, keyed by sender.
  ///
  /// Returns the next state and, keyed by recipient, the round-2 message for
  /// each other participant. Each one must reach only its recipient, inside an
  /// envelope.
  ///
  /// # Errors
  ///
  /// - [`CeremonyError::MissingParticipant`] or
  ///   [`CeremonyError::UnexpectedParticipant`] unless there is exactly one
  ///   message from every other participant.
  /// - [`CeremonyError::Malformed`] if a message does not decode exactly, or
  ///   its view commitment is not a valid, non-neutral point.
  /// - [`CeremonyError::InvalidCommitments`] if a proof of knowledge fails,
  ///   for example because the sender used another session.
  pub fn receive_commitments<R: RngCore + CryptoRng>(
    self,
    messages: BTreeMap<u16, Vec<u8>>,
    rng: &mut R,
  ) -> Result<(AwaitingShares, BTreeMap<u16, Vec<u8>>), CeremonyError> {
    let AwaitingCommitments {
      params,
      roster,
      me,
      context,
      machine,
      view_contribution,
      own_round1,
    } = self;
    check_senders(params, me, &messages)?;
    let threshold_params = params.threshold_params(params.participant(me)?)?;

    let mut parsed = HashMap::with_capacity(messages.len());
    let mut view_commitments = BTreeMap::new();
    view_commitments.insert(me, Ed25519::generator() * *view_contribution);
    for (index, bytes) in &messages {
      let malformed = CeremonyError::Malformed {
        participant: *index,
      };
      let (pedpop, view) = split_view_part(bytes).ok_or(malformed.clone())?;
      let mut reader = pedpop;
      let message =
        Round1Message::read(&mut reader, threshold_params).map_err(|_| malformed.clone())?;
      if !reader.is_empty() {
        return Err(malformed);
      }
      let view_commitment = read_point(view).ok_or(malformed)?;
      parsed.insert(params.participant(*index)?, message);
      view_commitments.insert(*index, view_commitment);
    }

    let (machine, shares) = machine
      .generate_secret_shares(rng, parsed)
      .map_err(pedpop_error)?;
    let mut outgoing = BTreeMap::new();
    for (participant, share) in shares {
      let mut message = share.serialize();
      message.extend_from_slice(view_contribution.to_repr().as_ref());
      outgoing.insert(u16::from(participant), message);
    }

    let mut round1 = messages;
    round1.insert(me, own_round1);
    Ok((
      AwaitingShares {
        params,
        roster,
        me,
        context,
        machine,
        view_contribution,
        view_commitments,
        round1,
      },
      outgoing,
    ))
  }
}

/// Waiting for the round-2 message that every other participant sent to this
/// participant.
pub struct AwaitingShares {
  params: GroupParams,
  roster: Roster,
  me: u16,
  context: [u8; 32],
  machine: KeyMachine<Ed25519>,
  view_contribution: Zeroizing<Scalar>,
  // Every participant's view-key commitment, this participant's included.
  view_commitments: BTreeMap<u16, Point>,
  // Every participant's round-1 message, this participant's included, as
  // received. Kept for the transcript and for adjudicating blame later.
  round1: BTreeMap<u16, Vec<u8>>,
}

impl AwaitingShares {
  /// Takes the round-2 messages addressed to this participant, keyed by
  /// sender, computes the key share and the view key, and signs the
  /// transcript.
  ///
  /// Returns the next state and this participant's confirmation, to send to
  /// every other participant.
  ///
  /// # Errors
  ///
  /// - [`CeremonyError::DeviceNotInRoster`] if `device` is not the roster
  ///   entry of this participant.
  /// - [`CeremonyError::MissingParticipant`] or
  ///   [`CeremonyError::UnexpectedParticipant`] unless there is exactly one
  ///   message from every other participant.
  /// - [`CeremonyError::Malformed`] if a message does not decode exactly.
  /// - [`CeremonyError::InvalidViewContribution`] if a view-key contribution
  ///   does not match its sender's round-1 commitment.
  /// - [`CeremonyError::InvalidShare`] if a share does not decrypt or does not
  ///   match its sender's commitments.
  pub fn receive_shares<R: RngCore + CryptoRng>(
    self,
    messages: &BTreeMap<u16, Vec<u8>>,
    device: &DeviceKeys,
    rng: &mut R,
  ) -> Result<(AwaitingConfirmations, IdentitySignature), CeremonyError> {
    let AwaitingShares {
      params,
      roster,
      me,
      context,
      machine,
      view_contribution,
      view_commitments,
      round1,
    } = self;
    check_device(&roster, me, device)?;
    check_senders(params, me, messages)?;
    let threshold_params = params.threshold_params(params.participant(me)?)?;

    let mut parsed = HashMap::with_capacity(messages.len());
    let mut view_key = Zeroizing::new(*view_contribution);
    for (index, bytes) in messages {
      let malformed = CeremonyError::Malformed {
        participant: *index,
      };
      let (pedpop, view) = split_view_part(bytes).ok_or(malformed.clone())?;
      let mut reader = pedpop;
      let message =
        Round2Message::read(&mut reader, threshold_params).map_err(|_| malformed.clone())?;
      if !reader.is_empty() {
        return Err(malformed);
      }
      let contribution = Zeroizing::new(read_scalar(view).ok_or(malformed)?);
      let commitment = view_commitments
        .get(index)
        .ok_or(CeremonyError::MissingParticipant(*index))?;
      if Ed25519::generator() * *contribution != *commitment {
        return Err(CeremonyError::InvalidViewContribution {
          participant: *index,
        });
      }
      *view_key += *contribution;
      parsed.insert(params.participant(*index)?, message);
    }
    let view_key_public = Ed25519::generator() * *view_key;
    if bool::from(view_key.is_zero())
      || view_key_public != view_commitments.values().copied().sum::<Point>()
    {
      return Err(CeremonyError::Library(String::from(
        "the view key does not match its commitments",
      )));
    }

    // `complete` is called here, before the confirmations, only to read the
    // group key and verification shares for the transcript. The keys stay in
    // `AwaitingConfirmations` and are released only after every confirmation
    // verifies, which is the confirmation `BlameMachine::complete` asks for.
    let keys = machine
      .calculate_share(rng, parsed)
      .map_err(pedpop_error)?
      .complete();
    let transcript_hash =
      confirmation_hash(params, &context, &roster, &round1, &keys, &view_key_public)?;
    let confirmation = device
      .identity()
      .sign(CONFIRMATION_DOMAIN, &transcript_hash)?;
    Ok((
      AwaitingConfirmations {
        params,
        roster,
        me,
        context,
        keys,
        view_key,
        view_key_public,
        transcript_hash,
      },
      confirmation,
    ))
  }
}

/// Waiting for the confirmation of every other participant.
pub struct AwaitingConfirmations {
  params: GroupParams,
  roster: Roster,
  me: u16,
  context: [u8; 32],
  keys: ThresholdKeys<Ed25519>,
  view_key: Zeroizing<Scalar>,
  view_key_public: Point,
  transcript_hash: [u8; 64],
}

impl AwaitingConfirmations {
  /// The hash every participant must have signed. Devices also show it to
  /// their users, as symbols, for the human comparison of
  /// `docs/multisig.md` §4.
  #[must_use]
  pub fn transcript_hash(&self) -> [u8; 64] {
    self.transcript_hash
  }

  /// Takes the confirmations of all other participants, keyed by sender, and
  /// releases the keys only if every one verifies over the local transcript
  /// hash under the sender's roster identity.
  ///
  /// # Errors
  ///
  /// - [`CeremonyError::MissingParticipant`] or
  ///   [`CeremonyError::UnexpectedParticipant`] unless there is exactly one
  ///   confirmation from every other participant.
  /// - [`CeremonyError::ConfirmationInvalid`] if a confirmation does not
  ///   verify: that participant saw a different ceremony, or is not who the
  ///   roster says. The keys are dropped and wiped.
  pub fn complete(
    self,
    confirmations: &BTreeMap<u16, IdentitySignature>,
  ) -> Result<GroupKeys, CeremonyError> {
    let AwaitingConfirmations {
      params,
      roster,
      me,
      context,
      keys,
      view_key,
      view_key_public,
      transcript_hash,
    } = self;
    check_senders(params, me, confirmations)?;
    for (index, confirmation) in confirmations {
      let member = roster
        .member(*index)
        .ok_or(CeremonyError::UnknownParticipant(*index))?;
      if !member
        .identity()
        .verify(CONFIRMATION_DOMAIN, &transcript_hash, confirmation)
      {
        return Err(CeremonyError::ConfirmationInvalid {
          participant: *index,
        });
      }
    }

    let mut verification_shares = Vec::with_capacity(usize::from(params.participants()));
    for index in params.indexes() {
      verification_shares.push(
        keys
          .original_verification_share(params.participant(index)?)
          .to_bytes(),
      );
    }
    let descriptor = GroupDescriptor {
      params,
      context,
      roster,
      group_key: keys.original_group_key().to_bytes(),
      view_key: view_key_public.to_bytes(),
      verification_shares,
      transcript_hash,
    };
    Ok(GroupKeys {
      participant: me,
      keys,
      view_key,
      descriptor,
    })
  }
}

/// The public description of a group. Identical on every member after a
/// confirmed ceremony.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct GroupDescriptor {
  params: GroupParams,
  context: [u8; 32],
  roster: Roster,
  group_key: [u8; 32],
  view_key: [u8; 32],
  verification_shares: Vec<[u8; 32]>,
  transcript_hash: [u8; 64],
}

impl GroupDescriptor {
  /// The `t`-of-`n` parameters.
  #[must_use]
  pub fn params(&self) -> GroupParams {
    self.params
  }

  /// The `PedPoP` context derived from the session id, parameters and roster.
  #[must_use]
  pub fn context(&self) -> [u8; 32] {
    self.context
  }

  /// The pinned member keys.
  #[must_use]
  pub fn roster(&self) -> &Roster {
    &self.roster
  }

  /// The group public key: the Monero public spend key of the group.
  #[must_use]
  pub fn group_key(&self) -> [u8; 32] {
    self.group_key
  }

  /// The Monero public view key of the group.
  #[must_use]
  pub fn view_key(&self) -> [u8; 32] {
    self.view_key
  }

  /// The verification share of participant `index`, if it exists.
  #[must_use]
  pub fn verification_share(&self, index: u16) -> Option<[u8; 32]> {
    usize::from(index)
      .checked_sub(1)
      .and_then(|position| self.verification_shares.get(position))
      .copied()
  }

  /// The confirmed transcript hash.
  #[must_use]
  pub fn transcript_hash(&self) -> [u8; 64] {
    self.transcript_hash
  }
}

/// The result of a confirmed ceremony: this participant's key share, the
/// group's private view key and the group descriptor.
pub struct GroupKeys {
  participant: u16,
  keys: ThresholdKeys<Ed25519>,
  view_key: Zeroizing<Scalar>,
  descriptor: GroupDescriptor,
}

impl GroupKeys {
  /// This participant's index.
  #[must_use]
  pub fn participant(&self) -> u16 {
    self.participant
  }

  /// This member's commit to the finished group: its identity signature over
  /// the transcript hash. A member that holds every other member's commit
  /// knows that every member holds its keys, so the group may receive funds.
  ///
  /// # Errors
  ///
  /// [`CeremonyError::DeviceNotInRoster`] if `device` is not this member.
  pub fn commit(&self, device: &DeviceKeys) -> Result<IdentitySignature, CeremonyError> {
    check_device(&self.descriptor.roster, self.participant, device)?;
    device
      .identity()
      .sign(COMMIT_DOMAIN, &self.descriptor.transcript_hash)
  }

  /// Whether `signature` is member `index`'s commit to this group.
  #[must_use]
  pub fn verify_commit(&self, index: u16, signature: &IdentitySignature) -> bool {
    index != self.participant
      && self.descriptor.roster.member(index).is_some_and(|member| {
        member
          .identity()
          .verify(COMMIT_DOMAIN, &self.descriptor.transcript_hash, signature)
      })
  }

  /// The public description of the group.
  #[must_use]
  pub fn descriptor(&self) -> &GroupDescriptor {
    &self.descriptor
  }

  /// The key share, for the signing engine. It must never be logged, and it
  /// must only be stored sealed (`docs/multisig.md` §3).
  #[must_use]
  pub fn threshold_keys(&self) -> &ThresholdKeys<Ed25519> {
    &self.keys
  }

  /// The group's private view key, shared by every member. It must never be
  /// logged, and it must only be stored sealed.
  #[must_use]
  pub fn view_key(&self) -> &Zeroizing<Scalar> {
    &self.view_key
  }
}

impl fmt::Debug for GroupKeys {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("GroupKeys")
      .field("participant", &self.participant)
      .field("descriptor", &self.descriptor)
      .finish_non_exhaustive()
  }
}

macro_rules! redacted_debug {
  ($($state:ident),*) => {
    $(
      impl fmt::Debug for $state {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
          f.debug_struct(stringify!($state))
            .field("params", &self.params)
            .field("me", &self.me)
            .finish_non_exhaustive()
        }
      }
    )*
  };
}
redacted_debug!(AwaitingCommitments, AwaitingShares, AwaitingConfirmations);

fn check_device(roster: &Roster, me: u16, device: &DeviceKeys) -> Result<(), CeremonyError> {
  match roster.member(me) {
    Some(member) if member == device.public() => Ok(()),
    _ => Err(CeremonyError::DeviceNotInRoster),
  }
}

/// The map must hold exactly one entry per other participant.
fn check_senders<V>(
  params: GroupParams,
  me: u16,
  messages: &BTreeMap<u16, V>,
) -> Result<(), CeremonyError> {
  for index in messages.keys() {
    if *index == me || params.participant(*index).is_err() {
      return Err(CeremonyError::UnexpectedParticipant(*index));
    }
  }
  for index in params.indexes() {
    if index != me && !messages.contains_key(&index) {
      return Err(CeremonyError::MissingParticipant(index));
    }
  }
  Ok(())
}

/// Splits a message into its `PedPoP` part and the trailing view-key part.
fn split_view_part(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
  let split = bytes.len().checked_sub(VIEW_PART_LEN)?;
  Some(bytes.split_at(split))
}

/// A canonical, torsion-free point other than the identity.
fn read_point(bytes: &[u8]) -> Option<Point> {
  let mut reader = bytes;
  let point = <Ed25519 as Ciphersuite>::read_G(&mut reader).ok()?;
  (reader.is_empty() && !bool::from(point.is_identity())).then_some(point)
}

/// A canonical, non-zero scalar.
fn read_scalar(bytes: &[u8]) -> Option<Scalar> {
  let mut reader = bytes;
  let scalar = <Ed25519 as Ciphersuite>::read_F(&mut reader).ok()?;
  (reader.is_empty() && !bool::from(scalar.is_zero())).then_some(scalar)
}

fn derive_context(params: GroupParams, roster: &Roster, session_id: &[u8; 32]) -> [u8; 32] {
  let mut transcript = RecommendedTranscript::new(CONTEXT_TRANSCRIPT);
  transcript.append_message(b"session", session_id);
  transcript.append_message(b"threshold", params.threshold().to_le_bytes());
  transcript.append_message(b"participants", params.participants().to_le_bytes());
  for member in roster.members() {
    transcript.append_message(b"member", member.to_bytes());
  }
  transcript.rng_seed(b"context")
}

fn confirmation_hash(
  params: GroupParams,
  context: &[u8; 32],
  roster: &Roster,
  round1: &BTreeMap<u16, Vec<u8>>,
  keys: &ThresholdKeys<Ed25519>,
  view_key_public: &Point,
) -> Result<[u8; 64], CeremonyError> {
  let mut transcript = RecommendedTranscript::new(CONFIRMATION_TRANSCRIPT);
  transcript.append_message(b"threshold", params.threshold().to_le_bytes());
  transcript.append_message(b"participants", params.participants().to_le_bytes());
  transcript.append_message(b"context", context);
  for member in roster.members() {
    transcript.append_message(b"member", member.to_bytes());
  }
  for index in params.indexes() {
    let message = round1
      .get(&index)
      .ok_or(CeremonyError::MissingParticipant(index))?;
    transcript.append_message(b"round1", message);
  }
  transcript.append_message(b"group_key", keys.original_group_key().to_bytes());
  for index in params.indexes() {
    transcript.append_message(
      b"verification_share",
      keys
        .original_verification_share(params.participant(index)?)
        .to_bytes(),
    );
  }
  transcript.append_message(b"view_key", view_key_public.to_bytes());
  let challenge = transcript.challenge(b"confirmation");
  let mut hash = [0; 64];
  // The recommended transcript is Blake2b-512, so the challenge is 64 bytes.
  hash.copy_from_slice(challenge.as_ref());
  Ok(hash)
}

fn pedpop_error(error: PedPoPError<Ed25519>) -> CeremonyError {
  match error {
    PedPoPError::InvalidCommitments(participant) => CeremonyError::InvalidCommitments {
      participant: u16::from(participant),
    },
    PedPoPError::InvalidShare { participant, blame } => CeremonyError::InvalidShare {
      participant: u16::from(participant),
      blame: blame.map(|proof| proof.serialize()),
    },
    PedPoPError::MissingParticipant(participant) => {
      CeremonyError::MissingParticipant(u16::from(participant))
    }
    // `PedPoPError<C>` implements `Debug` but not `Display`.
    other => CeremonyError::Library(format!("{other:?}")),
  }
}

const GROUP_KEYS_VERSION: u8 = 1;

impl GroupDescriptor {
  fn encode(&self, bytes: &mut Vec<u8>) {
    bytes.extend_from_slice(&self.params.threshold().to_le_bytes());
    bytes.extend_from_slice(&self.params.participants().to_le_bytes());
    bytes.extend_from_slice(&self.context);
    for member in self.roster.members() {
      bytes.extend_from_slice(&member.to_bytes());
    }
    bytes.extend_from_slice(&self.group_key);
    bytes.extend_from_slice(&self.view_key);
    for share in &self.verification_shares {
      bytes.extend_from_slice(share);
    }
    bytes.extend_from_slice(&self.transcript_hash);
  }

  fn decode(reader: &mut &[u8]) -> Option<GroupDescriptor> {
    let t = u16::from_le_bytes(take_array(reader)?);
    let n = u16::from_le_bytes(take_array(reader)?);
    let params = GroupParams::new(t, n).ok()?;
    let context = take_array(reader)?;
    let mut members = Vec::with_capacity(usize::from(n));
    for _ in 0..n {
      members.push(crate::MemberKeys::from_bytes(take(reader, crate::MEMBER_KEYS_LEN)?).ok()?);
    }
    let roster = Roster::new(params, members).ok()?;
    let group_key = take_array(reader)?;
    let view_key = take_array(reader)?;
    let mut verification_shares = Vec::with_capacity(usize::from(n));
    for _ in 0..n {
      verification_shares.push(take_array(reader)?);
    }
    let transcript_hash = take_array(reader)?;
    Some(GroupDescriptor {
      params,
      context,
      roster,
      group_key,
      view_key,
      verification_shares,
      transcript_hash,
    })
  }
}

impl GroupKeys {
  /// `version ‖ participant ‖ length ‖ key share ‖ private view key ‖
  /// descriptor`, for sealed storage only.
  pub(crate) fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
    let share = self.keys.serialize();
    let mut bytes = Zeroizing::new(Vec::with_capacity(share.len() + 4096));
    bytes.push(GROUP_KEYS_VERSION);
    bytes.extend_from_slice(&self.participant.to_le_bytes());
    bytes.extend_from_slice(&u64::try_from(share.len()).unwrap_or(u64::MAX).to_le_bytes());
    bytes.extend_from_slice(&share);
    bytes.extend_from_slice(self.view_key.to_repr().as_ref());
    self.descriptor.encode(&mut bytes);
    bytes
  }

  /// Rebuilds keys from [`GroupKeys::to_secret_bytes`] and checks that they
  /// are consistent: the share opens this participant's verification share,
  /// the key share belongs to the descriptor's group and parameters, and the
  /// private view key opens the public one.
  pub(crate) fn from_secret_bytes(bytes: &[u8]) -> Result<GroupKeys, CeremonyError> {
    let fail = CeremonyError::InvalidStoredKeys;
    let mut reader = bytes;
    let header: [u8; 3] = take_array(&mut reader).ok_or(fail("truncated keys"))?;
    if header[0] != GROUP_KEYS_VERSION {
      return Err(fail("unknown key format"));
    }
    let participant = u16::from_le_bytes([header[1], header[2]]);
    let length = usize::try_from(u64::from_le_bytes(
      take_array(&mut reader).ok_or(fail("truncated keys"))?,
    ))
    .map_err(|_| fail("truncated keys"))?;
    let mut share = take(&mut reader, length).ok_or(fail("truncated keys"))?;
    let keys = ThresholdKeys::<Ed25519>::read(&mut share).map_err(|_| fail("invalid key share"))?;
    if !share.is_empty() {
      return Err(fail("invalid key share"));
    }
    let view_key = Zeroizing::new(
      read_scalar(take(&mut reader, 32).ok_or(fail("truncated keys"))?)
        .ok_or(fail("invalid view key"))?,
    );
    let descriptor = GroupDescriptor::decode(&mut reader).ok_or(fail("invalid descriptor"))?;
    if !reader.is_empty() {
      return Err(fail("trailing data"));
    }

    let params = keys.params();
    let me = params.i();
    if u16::from(me) != participant
      || params.t() != descriptor.params.threshold()
      || params.n() != descriptor.params.participants()
      || keys.original_group_key().to_bytes() != descriptor.group_key
      || (Ed25519::generator() * *view_key).to_bytes() != descriptor.view_key
      || (Ed25519::generator() * **keys.original_secret_share()).to_bytes()
        != descriptor
          .verification_share(participant)
          .ok_or(fail("invalid participant"))?
    {
      return Err(fail("the keys do not match their group"));
    }
    for index in descriptor.params.indexes() {
      if Some(
        keys
          .original_verification_share(descriptor.params.participant(index)?)
          .to_bytes(),
      ) != descriptor.verification_share(index)
      {
        return Err(fail("the keys do not match their group"));
      }
    }
    Ok(GroupKeys {
      participant,
      keys,
      view_key,
      descriptor,
    })
  }
}

fn take<'a>(reader: &mut &'a [u8], length: usize) -> Option<&'a [u8]> {
  if reader.len() < length {
    return None;
  }
  let (taken, rest) = reader.split_at(length);
  *reader = rest;
  Some(taken)
}

fn take_array<const N: usize>(reader: &mut &[u8]) -> Option<[u8; N]> {
  take(reader, N)?.try_into().ok()
}
