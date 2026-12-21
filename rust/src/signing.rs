//! Spending as a group: proposals, local reconstruction, and the two signing
//! rounds of FROSTLASS as implemented by `monero-wallet`
//! (`docs/multisig.md` §5).
//!
//! 1. A member builds a [`Proposal`]: the inputs with their decoys, the
//!    payments, data, fee rate, a fresh outgoing view key and exactly `t`
//!    signers. It travels to the others inside an envelope.
//! 2. Every signer rebuilds the transaction itself from the proposal's fields
//!    ([`summarize`] shows what it pays, its fee and its change), with the change
//!    always going back to the signer's own group. What is shown is what is
//!    signed: a proposer cannot make another signer sign anything else.
//! 3. [`approve`]: `monero-wallet` refuses inputs that do not belong to the
//!    group, then the first round creates nonces that only live in memory.
//!    `monero-wallet` cannot cache them; an interrupted signature starts again
//!    with new ones.
//! 4. Second round, then [`AwaitingSignatureShares::complete`] assembles the
//!    transaction and checks it against the proposal (`Eventuality`) before
//!    anyone publishes it.
//!
//! The envelope session of the signing messages is [`Proposal::id`], a hash of
//! the whole proposal. A signer's first-round statement, signed with its
//! identity key, is therefore its receipt of having approved exactly that
//! proposal.

use core::fmt;
use std::{
  collections::{BTreeMap, HashMap},
  io::Read as _,
};

use rand_core::{CryptoRng, RngCore};
use transcript::{RecommendedTranscript, Transcript as _};
use zeroize::Zeroizing;

use dkg::Participant;
use modular_frost::{
  sign::{PreprocessMachine as _, SignMachine as _, SignatureMachine as _, Writable as _},
  FrostError,
};
use monero_wallet::{
  address::{MoneroAddress, Network},
  ed25519::{Point, Scalar},
  interface::FeeRate,
  ringct::RctType,
  send::{
    Change, Eventuality, SendError, SignableTransaction, TransactionSignMachine,
    TransactionSignatureMachine,
  },
  transaction::Transaction,
  OutputWithDecoys, ViewPair,
};
use thiserror::Error;

use crate::ceremony::GroupKeys;

const PROPOSAL_VERSION: u8 = 1;
const PROPOSAL_ID_TRANSCRIPT: &[u8] = b"Monero Multisig proposal id v1";
/// Payments per transaction. Monero allows 16 outputs and the group always
/// takes one for its change.
pub const MAX_PAYMENTS: usize = 15;
const MAX_ADDRESS_LEN: usize = 256;

/// Why a proposal or a signing step was refused.
#[derive(Clone, PartialEq, Eq, Debug, Error)]
pub enum SigningError {
  /// The proposal is malformed or inconsistent.
  #[error("invalid proposal: {0}")]
  InvalidProposal(&'static str),
  /// The signer set is not exactly `t` distinct members.
  #[error("invalid signer set: {0}")]
  InvalidSigners(&'static str),
  /// The local member is not one of the proposal's signers.
  #[error("this member is not a signer of the proposal")]
  NotASigner,
  /// An input does not belong to the group.
  #[error("an input does not belong to the group")]
  InputNotOwned,
  /// `monero-wallet` refused to build the transaction.
  #[error("the transaction cannot be built: {0}")]
  Transaction(String),
  /// The inputs do not cover the payments and the fee.
  #[error("not enough funds: inputs {inputs}, payments {outputs}, fee {necessary_fee:?}")]
  NotEnoughFunds {
    /// What the inputs bring.
    inputs: u64,
    /// What the payments need.
    outputs: u64,
    /// The fee on top, when the payments alone did not already exceed the
    /// inputs.
    necessary_fee: Option<u64>,
  },
  /// A message from another signer is missing.
  #[error("missing message from signer {0}")]
  MissingSigner(u16),
  /// A message from someone who is not another signer was supplied.
  #[error("unexpected message from participant {0}")]
  UnexpectedSigner(u16),
  /// A signer's message does not decode exactly.
  #[error("malformed message from signer {signer}")]
  Malformed {
    /// The sender.
    signer: u16,
  },
  /// A signer's first-round message is invalid.
  #[error("invalid preprocess from signer {signer}")]
  InvalidPreprocess {
    /// The signer at fault.
    signer: u16,
  },
  /// A signer's signature share is invalid.
  #[error("invalid signature share from signer {signer}")]
  InvalidShare {
    /// The signer at fault.
    signer: u16,
  },
  /// Another FROST failure.
  #[error("signing failed: {0}")]
  Frost(String),
  /// The signed transaction does not match the proposal.
  #[error("the signed transaction does not match the proposal")]
  EventualityMismatch,
}

/// Everything a member needs to rebuild, check and sign one transaction.
///
/// It contains the transaction's outgoing view key, a secret: it must only
/// travel inside envelopes.
#[derive(Clone)]
pub struct Proposal {
  network: Network,
  rct_type: RctType,
  outgoing_view_key: Zeroizing<[u8; 32]>,
  signers: Vec<u16>,
  inputs: Vec<OutputWithDecoys>,
  payments: Vec<(MoneroAddress, u64)>,
  data: Vec<Vec<u8>>,
  fee_rate: FeeRate,
}

impl Proposal {
  /// Builds a proposal. `outgoing_view_key` must be fresh and random for every
  /// proposal: `monero-wallet` warns that reusing it across conflicting
  /// transactions may reuse ephemeral secrets.
  ///
  /// # Errors
  ///
  /// [`SigningError::InvalidProposal`] or [`SigningError::InvalidSigners`] for
  /// empty inputs or payments, more than [`MAX_PAYMENTS`] payments, an address
  /// of another network, or signers that are not strictly increasing.
  #[allow(clippy::too_many_arguments)]
  pub fn new(
    network: Network,
    rct_type: RctType,
    outgoing_view_key: Zeroizing<[u8; 32]>,
    signers: Vec<u16>,
    inputs: Vec<OutputWithDecoys>,
    payments: Vec<(MoneroAddress, u64)>,
    data: Vec<Vec<u8>>,
    fee_rate: FeeRate,
  ) -> Result<Proposal, SigningError> {
    // Arbitrary transaction extra would be signed without being shown in the
    // summary (it could tag the transaction), so none is accepted.
    if !data.is_empty() {
      return Err(SigningError::InvalidProposal("extra data is not supported"));
    }
    // The only type the current hard forks (15, 16) accept: anything else is
    // an unconfirmable transaction that would still reserve the inputs.
    if rct_type != RctType::ClsagBulletproofPlus {
      return Err(SigningError::InvalidProposal(
        "only CLSAG with Bulletproofs+ is accepted",
      ));
    }
    if inputs.is_empty() {
      return Err(SigningError::InvalidProposal("no inputs"));
    }
    if payments.is_empty() || payments.len() > MAX_PAYMENTS {
      return Err(SigningError::InvalidProposal(
        "1 to 15 payments are required",
      ));
    }
    if payments
      .iter()
      .any(|(address, _)| address.network() != network)
    {
      return Err(SigningError::InvalidProposal(
        "a payment is for another network",
      ));
    }
    if signers.is_empty()
      || signers.contains(&0)
      || signers.windows(2).any(|pair| pair[0] >= pair[1])
    {
      return Err(SigningError::InvalidSigners(
        "signers must be distinct, non-zero and in increasing order",
      ));
    }
    if signers.len() > usize::from(crate::MAX_PARTICIPANTS) {
      return Err(SigningError::InvalidSigners("too many signers"));
    }
    // These bounds keep every length of the encoding within its field.
    if inputs.len() > usize::from(u16::MAX) {
      return Err(SigningError::InvalidProposal("too many inputs"));
    }
    if data.len() > usize::from(u8::MAX)
      || data.iter().any(|field| field.len() > usize::from(u16::MAX))
    {
      return Err(SigningError::InvalidProposal("too much data"));
    }
    Ok(Proposal {
      network,
      rct_type,
      outgoing_view_key,
      signers,
      inputs,
      payments,
      data,
      fee_rate,
    })
  }

  /// The signers, in increasing order.
  #[must_use]
  pub fn signers(&self) -> &[u16] {
    &self.signers
  }

  /// The payments, as the proposer wrote them.
  #[must_use]
  pub fn payments(&self) -> &[(MoneroAddress, u64)] {
    &self.payments
  }

  /// The outputs the proposal spends, with their rings.
  #[must_use]
  pub fn inputs(&self) -> &[OutputWithDecoys] {
    &self.inputs
  }

  /// The network the proposal is for.
  #[must_use]
  pub fn network(&self) -> Network {
    self.network
  }

  /// The one-time keys of the outputs the proposal spends.
  pub(crate) fn input_keys(&self) -> Vec<[u8; 32]> {
    self
      .inputs
      .iter()
      .map(|input| input.key().compress().to_bytes())
      .collect()
  }

  /// A hash of the whole proposal: the envelope session of its signing
  /// messages.
  #[must_use]
  pub fn id(&self) -> [u8; 32] {
    let mut transcript = RecommendedTranscript::new(PROPOSAL_ID_TRANSCRIPT);
    transcript.append_message(b"proposal", self.to_bytes());
    transcript.rng_seed(b"id")
  }

  /// The canonical encoding.
  #[must_use]
  pub fn to_bytes(&self) -> Vec<u8> {
    let mut bytes = vec![PROPOSAL_VERSION, network_byte(self.network)];
    bytes.push(u8::from(self.rct_type));
    bytes.extend_from_slice(self.outgoing_view_key.as_ref());
    // Every length below is bounded by `new`, so none is truncated.
    push_len_u8(&mut bytes, self.signers.len());
    for signer in &self.signers {
      bytes.extend_from_slice(&signer.to_le_bytes());
    }
    push_len_u16(&mut bytes, self.inputs.len());
    for input in &self.inputs {
      let serialized = input.serialize();
      push_len_u32(&mut bytes, serialized.len());
      bytes.extend_from_slice(&serialized);
    }
    push_len_u8(&mut bytes, self.payments.len());
    for (address, amount) in &self.payments {
      let address = address.to_string();
      push_len_u16(&mut bytes, address.len());
      bytes.extend_from_slice(address.as_bytes());
      bytes.extend_from_slice(&amount.to_le_bytes());
    }
    push_len_u8(&mut bytes, self.data.len());
    for field in &self.data {
      push_len_u16(&mut bytes, field.len());
      bytes.extend_from_slice(field);
    }
    // Writing to a Vec cannot fail.
    let _ = self.fee_rate.write(&mut bytes);
    bytes
  }

  /// Decodes [`Proposal::to_bytes`] and validates it like [`Proposal::new`].
  ///
  /// # Errors
  ///
  /// [`SigningError::InvalidProposal`] for any malformed or trailing data.
  pub fn from_bytes(bytes: &[u8]) -> Result<Proposal, SigningError> {
    const MALFORMED: SigningError = SigningError::InvalidProposal("malformed encoding");
    let mut reader = bytes;
    let header = read_array::<3>(&mut reader).ok_or(MALFORMED)?;
    if header[0] != PROPOSAL_VERSION {
      return Err(SigningError::InvalidProposal("unknown version"));
    }
    let network = network_from_byte(header[1]).ok_or(MALFORMED)?;
    let rct_type = RctType::try_from(header[2]).map_err(|()| MALFORMED)?;
    let outgoing_view_key = Zeroizing::new(read_array::<32>(&mut reader).ok_or(MALFORMED)?);

    let count = usize::from(read_array::<1>(&mut reader).ok_or(MALFORMED)?[0]);
    let mut signers = Vec::with_capacity(count);
    for _ in 0..count {
      signers.push(u16::from_le_bytes(
        read_array(&mut reader).ok_or(MALFORMED)?,
      ));
    }

    let count = usize::from(u16::from_le_bytes(
      read_array(&mut reader).ok_or(MALFORMED)?,
    ));
    let mut inputs = Vec::with_capacity(count.min(64));
    for _ in 0..count {
      let length = usize::try_from(u32::from_le_bytes(
        read_array(&mut reader).ok_or(MALFORMED)?,
      ))
      .map_err(|_| MALFORMED)?;
      let mut field = take(&mut reader, length).ok_or(MALFORMED)?;
      let input = OutputWithDecoys::read(&mut field).map_err(|_| MALFORMED)?;
      if !field.is_empty() {
        return Err(MALFORMED);
      }
      inputs.push(input);
    }

    let count = usize::from(read_array::<1>(&mut reader).ok_or(MALFORMED)?[0]);
    let mut payments = Vec::with_capacity(count.min(MAX_PAYMENTS));
    for _ in 0..count {
      let length = usize::from(u16::from_le_bytes(
        read_array(&mut reader).ok_or(MALFORMED)?,
      ));
      if length > MAX_ADDRESS_LEN {
        return Err(MALFORMED);
      }
      let text =
        core::str::from_utf8(take(&mut reader, length).ok_or(MALFORMED)?).map_err(|_| MALFORMED)?;
      let address = MoneroAddress::from_str(network, text)
        .map_err(|_| SigningError::InvalidProposal("invalid payment address"))?;
      let amount = u64::from_le_bytes(read_array(&mut reader).ok_or(MALFORMED)?);
      payments.push((address, amount));
    }

    let count = usize::from(read_array::<1>(&mut reader).ok_or(MALFORMED)?[0]);
    let mut data = Vec::with_capacity(count);
    for _ in 0..count {
      let length = usize::from(u16::from_le_bytes(
        read_array(&mut reader).ok_or(MALFORMED)?,
      ));
      data.push(take(&mut reader, length).ok_or(MALFORMED)?.to_vec());
    }

    let fee_rate = FeeRate::read(&mut reader).map_err(|_| MALFORMED)?;
    if !reader.is_empty() {
      return Err(MALFORMED);
    }
    Proposal::new(
      network,
      rct_type,
      outgoing_view_key,
      signers,
      inputs,
      payments,
      data,
      fee_rate,
    )
  }
}

impl PartialEq for Proposal {
  fn eq(&self, other: &Self) -> bool {
    self.to_bytes() == other.to_bytes()
  }
}
impl Eq for Proposal {}

impl fmt::Debug for Proposal {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Proposal")
      .field("network", &self.network)
      .field("signers", &self.signers)
      .field("inputs", &self.inputs.len())
      .field("payments", &self.payments)
      .finish_non_exhaustive()
  }
}

/// What a proposal does, computed by this member from the proposal's fields.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Summary {
  /// Recipients and amounts, in atomic units.
  pub payments: Vec<(MoneroAddress, u64)>,
  /// Sum of the inputs spent.
  pub inputs_total: u64,
  /// The fee the transaction pays.
  pub fee: u64,
  /// What returns to the group.
  pub change: u64,
  /// The members who will sign.
  pub signers: Vec<u16>,
}

/// The group's view pair: its public spend key and private view key. Every
/// member scans with it.
///
/// # Errors
///
/// [`SigningError::Transaction`] if `monero-wallet` rejects the keys.
pub fn view_pair(keys: &GroupKeys) -> Result<ViewPair, SigningError> {
  let spend = Point::from(keys.threshold_keys().original_group_key().0);
  let view = Zeroizing::new(Scalar::from(**keys.view_key()));
  ViewPair::new(spend, view).map_err(|error| SigningError::Transaction(error.to_string()))
}

/// Rebuilds the proposal's transaction locally and reports what it does.
///
/// # Errors
///
/// See [`SigningError`]; nothing that fails here can be signed.
pub fn summarize(keys: &GroupKeys, proposal: &Proposal) -> Result<Summary, SigningError> {
  let signable = build(keys, proposal)?;
  let mut inputs_total: u64 = 0;
  for input in &proposal.inputs {
    inputs_total = inputs_total
      .checked_add(input.commitment().amount)
      .ok_or(SigningError::InvalidProposal("input amounts overflow"))?;
  }
  let mut payments_total: u64 = 0;
  for (_, amount) in &proposal.payments {
    payments_total = payments_total
      .checked_add(*amount)
      .ok_or(SigningError::InvalidProposal("payment amounts overflow"))?;
  }
  let fee = signable.necessary_fee();
  let change = inputs_total
    .checked_sub(payments_total)
    .and_then(|rest| rest.checked_sub(fee))
    .ok_or(SigningError::InvalidProposal(
      "the inputs do not cover the payments and fee",
    ))?;
  Ok(Summary {
    payments: proposal.payments.clone(),
    inputs_total,
    fee,
    change,
    signers: proposal.signers.clone(),
  })
}

/// Approves a proposal as this member and starts signing.
///
/// Returns the first-round message, to send to every other signer.
///
/// # Errors
///
/// [`SigningError::NotASigner`], [`SigningError::InputNotOwned`], or anything
/// [`summarize`] refuses.
pub fn approve<R: RngCore + CryptoRng>(
  keys: &GroupKeys,
  proposal: &Proposal,
  rng: &mut R,
) -> Result<(AwaitingPreprocesses, Vec<u8>), SigningError> {
  let me = keys.participant();
  if !proposal.signers.contains(&me) {
    return Err(SigningError::NotASigner);
  }
  let signable = build(keys, proposal)?;
  let eventuality = Eventuality::from(signable.clone());
  let machine = signable
    .multisig(keys.threshold_keys().clone())
    .map_err(send_error)?;
  let (machine, preprocess) = machine.preprocess(rng);
  Ok((
    AwaitingPreprocesses {
      me,
      signers: proposal.signers.clone(),
      machine,
      eventuality,
    },
    preprocess.serialize(),
  ))
}

/// Waiting for the first-round message of every other signer.
pub struct AwaitingPreprocesses {
  me: u16,
  signers: Vec<u16>,
  machine: TransactionSignMachine,
  eventuality: Eventuality,
}

impl AwaitingPreprocesses {
  /// Takes the other signers' first-round messages and returns this signer's
  /// signature share, to send to every other signer.
  ///
  /// # Errors
  ///
  /// [`SigningError::MissingSigner`], [`SigningError::UnexpectedSigner`],
  /// [`SigningError::Malformed`], or a FROST error naming the signer at fault.
  pub fn sign(
    self,
    preprocesses: &BTreeMap<u16, Vec<u8>>,
  ) -> Result<(AwaitingSignatureShares, Vec<u8>), SigningError> {
    check_signers(&self.signers, self.me, preprocesses)?;
    let mut parsed = HashMap::with_capacity(preprocesses.len());
    for (index, bytes) in preprocesses {
      let mut reader = bytes.as_slice();
      let preprocess = self
        .machine
        .read_preprocess(&mut reader)
        .map_err(|_| SigningError::Malformed { signer: *index })?;
      if !reader.is_empty() {
        return Err(SigningError::Malformed { signer: *index });
      }
      parsed.insert(participant(*index)?, preprocess);
    }
    let (machine, share) = self.machine.sign(parsed, &[]).map_err(frost_error)?;
    Ok((
      AwaitingSignatureShares {
        me: self.me,
        signers: self.signers,
        machine,
        eventuality: self.eventuality,
      },
      share.serialize(),
    ))
  }
}

/// Waiting for the signature share of every other signer.
pub struct AwaitingSignatureShares {
  me: u16,
  signers: Vec<u16>,
  machine: TransactionSignatureMachine,
  eventuality: Eventuality,
}

impl AwaitingSignatureShares {
  /// Takes the other signers' shares, assembles the transaction and checks it
  /// against the proposal.
  ///
  /// # Errors
  ///
  /// [`SigningError::MissingSigner`], [`SigningError::UnexpectedSigner`],
  /// [`SigningError::Malformed`], [`SigningError::InvalidShare`] naming the
  /// signer at fault, or [`SigningError::EventualityMismatch`].
  pub fn complete(self, shares: &BTreeMap<u16, Vec<u8>>) -> Result<Transaction, SigningError> {
    check_signers(&self.signers, self.me, shares)?;
    let mut parsed = HashMap::with_capacity(shares.len());
    for (index, bytes) in shares {
      let mut reader = bytes.as_slice();
      let share = self
        .machine
        .read_share(&mut reader)
        .map_err(|_| SigningError::Malformed { signer: *index })?;
      if !reader.is_empty() {
        return Err(SigningError::Malformed { signer: *index });
      }
      parsed.insert(participant(*index)?, share);
    }
    let transaction = self.machine.complete(parsed).map_err(frost_error)?;
    if !self.eventuality.matches(&transaction.clone().into()) {
      return Err(SigningError::EventualityMismatch);
    }
    Ok(transaction)
  }
}

macro_rules! redacted_debug {
  ($($state:ident),*) => {
    $(
      impl fmt::Debug for $state {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
          f.debug_struct(stringify!($state))
            .field("me", &self.me)
            .field("signers", &self.signers)
            .finish_non_exhaustive()
        }
      }
    )*
  };
}
redacted_debug!(AwaitingPreprocesses, AwaitingSignatureShares);

/// The transaction every honest signer builds from the same proposal.
pub(crate) fn build(
  keys: &GroupKeys,
  proposal: &Proposal,
) -> Result<SignableTransaction, SigningError> {
  let params = keys.descriptor().params();
  if proposal.signers.len() != usize::from(params.threshold()) {
    return Err(SigningError::InvalidSigners(
      "exactly t signers are required",
    ));
  }
  if proposal
    .signers
    .iter()
    .any(|signer| *signer == 0 || *signer > params.participants())
  {
    return Err(SigningError::InvalidSigners("a signer is not a member"));
  }
  SignableTransaction::new(
    proposal.rct_type,
    proposal.outgoing_view_key.clone(),
    proposal.inputs.clone(),
    proposal.payments.clone(),
    // The change always returns to this member's own group.
    Change::new(view_pair(keys)?, None),
    proposal.data.clone(),
    proposal.fee_rate,
  )
  .map_err(send_error)
}

/// The map must hold exactly one entry per other signer.
fn check_signers<V>(
  signers: &[u16],
  me: u16,
  messages: &BTreeMap<u16, V>,
) -> Result<(), SigningError> {
  for index in messages.keys() {
    if *index == me || !signers.contains(index) {
      return Err(SigningError::UnexpectedSigner(*index));
    }
  }
  for signer in signers {
    if *signer != me && !messages.contains_key(signer) {
      return Err(SigningError::MissingSigner(*signer));
    }
  }
  Ok(())
}

fn participant(index: u16) -> Result<Participant, SigningError> {
  Participant::new(index).ok_or(SigningError::UnexpectedSigner(index))
}

fn send_error(error: SendError) -> SigningError {
  match error {
    SendError::WrongPrivateKey => SigningError::InputNotOwned,
    SendError::NotEnoughFunds {
      inputs,
      outputs,
      necessary_fee,
    } => SigningError::NotEnoughFunds {
      inputs,
      outputs,
      necessary_fee,
    },
    other => SigningError::Transaction(other.to_string()),
  }
}

fn frost_error(error: FrostError) -> SigningError {
  match error {
    FrostError::InvalidShare(signer) => SigningError::InvalidShare {
      signer: u16::from(signer),
    },
    FrostError::InvalidPreprocess(signer) => SigningError::InvalidPreprocess {
      signer: u16::from(signer),
    },
    other => SigningError::Frost(other.to_string()),
  }
}

fn network_byte(network: Network) -> u8 {
  match network {
    Network::Mainnet => 0,
    Network::Stagenet => 1,
    Network::Testnet => 2,
  }
}

fn network_from_byte(byte: u8) -> Option<Network> {
  match byte {
    0 => Some(Network::Mainnet),
    1 => Some(Network::Stagenet),
    2 => Some(Network::Testnet),
    _ => None,
  }
}

fn push_len_u8(bytes: &mut Vec<u8>, length: usize) {
  bytes.push(u8::try_from(length).unwrap_or(u8::MAX));
}

fn push_len_u16(bytes: &mut Vec<u8>, length: usize) {
  bytes.extend_from_slice(&u16::try_from(length).unwrap_or(u16::MAX).to_le_bytes());
}

fn push_len_u32(bytes: &mut Vec<u8>, length: usize) {
  bytes.extend_from_slice(&u32::try_from(length).unwrap_or(u32::MAX).to_le_bytes());
}

fn read_array<const N: usize>(reader: &mut &[u8]) -> Option<[u8; N]> {
  let mut array = [0; N];
  reader.read_exact(&mut array).ok()?;
  Some(array)
}

fn take<'a>(reader: &mut &'a [u8], length: usize) -> Option<&'a [u8]> {
  if reader.len() < length {
    return None;
  }
  let (taken, rest) = reader.split_at(length);
  *reader = rest;
  Some(taken)
}
