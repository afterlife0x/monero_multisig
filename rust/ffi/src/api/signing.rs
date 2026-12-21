//! Proposals and threshold signing (`docs/multisig.md` §5).

use flutter_rust_bridge::{frb, DartFnFuture};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use monero_multisig_core::signing::{
  self, AwaitingPreprocesses, AwaitingSignatureShares, Proposal, SigningError,
};
use monero_wallet::{
  address::{MoneroAddress, Network as MoneroNetwork},
  interface::{prelude::*, FeePriority},
  ringct::RctType,
  transaction::Transaction,
  OutputWithDecoys,
};

use super::{
  ceremony::GroupKeysHandle,
  error::{ErrorKind, MultisigError},
  node::{node_error, DartTransport, NodeLogin, NodeRequest, NodeResponse},
  to_map,
  wallet::WalletHandle,
  IndexedBytes,
};

/// Monero's ring size since the v15 hard fork.
const RING_SIZE: u8 = 16;

/// The Monero network.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Network {
  /// The real network.
  Mainnet,
  /// The test network with valueless coins.
  Stagenet,
  /// The developers' test network.
  Testnet,
}

impl From<MoneroNetwork> for Network {
  fn from(network: MoneroNetwork) -> Network {
    match network {
      MoneroNetwork::Mainnet => Network::Mainnet,
      MoneroNetwork::Stagenet => Network::Stagenet,
      MoneroNetwork::Testnet => Network::Testnet,
    }
  }
}

impl From<Network> for MoneroNetwork {
  fn from(network: Network) -> MoneroNetwork {
    match network {
      Network::Mainnet => MoneroNetwork::Mainnet,
      Network::Stagenet => MoneroNetwork::Stagenet,
      Network::Testnet => MoneroNetwork::Testnet,
    }
  }
}

/// How fast the transaction should confirm; higher costs more.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Priority {
  /// Monero's lowest priority.
  Low,
  /// Monero's default.
  Normal,
  /// Above default.
  Elevated,
  /// Monero's highest priority.
  High,
}

/// A payment: an address and an amount in atomic units.
pub struct Payment {
  /// The destination address.
  pub address: String,
  /// The amount, in atomic units.
  pub amount: u64,
}

/// What a proposal does, as this member reconstructs it from the proposal
/// alone. Show it before approving.
pub struct Summary {
  /// The proposal's identifier; also the session of its signing envelopes.
  pub id: Vec<u8>,
  /// Who will sign.
  pub signers: Vec<u16>,
  /// The payments.
  pub payments: Vec<Payment>,
  /// What the inputs bring.
  pub inputs_total: u64,
  /// The fee.
  pub fee: u64,
  /// What returns to the group.
  pub change: u64,
  /// The network the proposal is for. Approving checks it against the
  /// network the app expects.
  pub network: Network,
}

/// This group's address on `network`.
#[frb(sync)]
pub fn group_address(keys: &GroupKeysHandle, network: Network) -> Result<String, MultisigError> {
  let view_pair = signing::view_pair(&keys.0).map_err(MultisigError::from)?;
  Ok(view_pair.legacy_address(network.into()).to_string())
}

/// Builds a proposal to pay `payments`, to be signed by `signers` (exactly
/// the group's threshold, in increasing order). Picks the wallet's largest
/// unlocked outputs until they cover the payments and the fee, and fetches
/// their decoys from the node. The wallet must be synced.
///
/// The fee rate comes from the node, which could inflate it. The proposal is
/// refused if its fee exceeds `max_fee` (atomic units), the most the app is
/// willing to pay; every member also sees the fee before approving.
#[allow(clippy::too_many_arguments)]
pub async fn propose(
  wallet: &WalletHandle,
  keys: &GroupKeysHandle,
  node: impl Fn(NodeRequest) -> DartFnFuture<NodeResponse> + Send + Sync + 'static,
  login: Option<NodeLogin>,
  network: Network,
  signers: Vec<u16>,
  payments: Vec<Payment>,
  priority: Priority,
  max_fee: u64,
) -> Result<Vec<u8>, MultisigError> {
  let cache_tag = network_tag(network);
  let network = MoneroNetwork::from(network);
  let payments = payments
    .iter()
    .map(|payment| {
      MoneroAddress::from_str(network, &payment.address)
        .map(|address| (address, payment.amount))
        .map_err(|error| MultisigError::bad_input(&format!("invalid address: {error}")))
    })
    .collect::<Result<Vec<_>, _>>()?;
  // A new proposal first takes one input of every pending proposal, so it
  // replaces them (at most one can confirm); then the largest outputs.
  let (candidates, replacing) = {
    let wallet = wallet.lock();
    let mut first = wallet.replacement_inputs().map_err(MultisigError::from)?;
    first.sort_by_key(|output| std::cmp::Reverse(output.commitment().amount));
    let replacing = first.len();
    let mut rest = wallet.spendable();
    rest.sort_by_key(|output| std::cmp::Reverse(output.commitment().amount));
    first.extend(rest);
    (first, replacing)
  };

  let daemon = DartTransport::new(node, login).connect().await?;
  let latest = daemon.latest_block_number().await.map_err(node_error)?;
  let rct_type = match daemon
    .block_by_number(latest)
    .await
    .map_err(node_error)?
    .header
    .hardfork_version
  {
    15 | 16 => RctType::ClsagBulletproofPlus,
    _ => return Err(node_error("unsupported hard fork version")),
  };
  // Any rate: the total is checked against `max_fee` below.
  let fee_rate = daemon
    .fee_rate(fee_priority(priority), u64::MAX)
    .await
    .map_err(|error| node_error(format!("{error:?}")))?;

  // The output distribution is downloaded once per network, not per input.
  let decoys = crate::decoys::DecoySource::new(&daemon, cache_tag);
  let mut inputs = Vec::new();
  let mut shortfall = None;
  for candidate in candidates {
    inputs.push(
      OutputWithDecoys::new(&mut OsRng, &decoys, RING_SIZE, latest, candidate)
        .await
        .map_err(node_error)?,
    );
    let mut outgoing_view_key = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(outgoing_view_key.as_mut());
    let proposal = Proposal::new(
      network,
      rct_type,
      outgoing_view_key,
      signers.clone(),
      inputs.clone(),
      payments.clone(),
      vec![],
      fee_rate,
    )
    .map_err(MultisigError::from)?;
    match signing::summarize(&keys.0, &proposal) {
      Ok(summary) if summary.fee > max_fee => {
        return Err(MultisigError::new(
          ErrorKind::Node,
          format!("the fee {} exceeds the limit {max_fee}", summary.fee),
        ))
      }
      // Every replacement input goes in, even when fewer would pay.
      Ok(_) if inputs.len() >= replacing => return Ok(proposal.to_bytes()),
      Ok(_) => {}
      Err(error @ SigningError::NotEnoughFunds { .. }) => shortfall = Some(error),
      Err(error) => return Err(error.into()),
    }
  }
  Err(shortfall.map_or_else(
    || MultisigError::new(ErrorKind::NotEnoughFunds, "no unlocked funds".to_owned()),
    MultisigError::from,
  ))
}

/// Downloads what choosing decoys needs ahead of a payment, so that
/// preparing it later is quick. Kept for the life of the app.
pub async fn warm_decoys(
  node: impl Fn(NodeRequest) -> DartFnFuture<NodeResponse> + Send + Sync + 'static,
  login: Option<NodeLogin>,
  network: Network,
) -> Result<(), MultisigError> {
  let daemon = DartTransport::new(node, login).connect().await?;
  crate::decoys::DecoySource::new(&daemon, network_tag(network))
    .warm()
    .await
    .map_err(node_error)
}

/// Where decoy-selection data is kept between sessions (the app's support
/// directory). Without it, it is kept in memory only.
#[frb(sync)]
pub fn set_decoy_cache_directory(path: String) {
  crate::decoys::set_directory(path.into());
}

fn network_tag(network: Network) -> u8 {
  match network {
    Network::Mainnet => 0,
    Network::Stagenet => 1,
    Network::Testnet => 2,
  }
}

/// Reconstructs what `proposal` does, with change to this group.
pub fn summarize(keys: &GroupKeysHandle, proposal: Vec<u8>) -> Result<Summary, MultisigError> {
  let proposal = Proposal::from_bytes(&proposal).map_err(MultisigError::from)?;
  let summary = signing::summarize(&keys.0, &proposal).map_err(MultisigError::from)?;
  Ok(Summary {
    id: proposal.id().to_vec(),
    signers: summary.signers,
    payments: summary
      .payments
      .into_iter()
      .map(|(address, amount)| Payment {
        address: address.to_string(),
        amount,
      })
      .collect(),
    inputs_total: summary.inputs_total,
    fee: summary.fee,
    change: summary.change,
    network: proposal.network().into(),
  })
}

fn fee_priority(priority: Priority) -> FeePriority {
  match priority {
    Priority::Low => FeePriority::Unimportant,
    Priority::Normal => FeePriority::Normal,
    Priority::Elevated => FeePriority::Elevated,
    Priority::High => FeePriority::Priority,
  }
}

// Boxed: the two states differ a lot in size.
enum Stage {
  Preprocesses(Box<AwaitingPreprocesses>),
  Shares(Box<AwaitingSignatureShares>),
}

/// This member's side of signing one proposal. Like the ceremony, a step
/// called out of order changes nothing, and any other failure ends the
/// session: nonces are never reused.
#[frb(opaque)]
pub struct SigningSession {
  stage: Option<Stage>,
  preprocess: Vec<u8>,
}

impl SigningSession {
  /// Approves `proposal`: checks it against `wallet`, reserves its inputs
  /// and starts signing. Only call this after the device owner accepted the
  /// [`Summary`].
  ///
  /// Refused unless the proposal is for `network` (the app's), every input
  /// is the output this wallet counts for its key (unspent, unlocked; never a
  /// burning-bug duplicate), and it conflicts with every other pending
  /// proposal, so a retry can never pay twice.
  pub fn approve(
    keys: &GroupKeysHandle,
    wallet: &WalletHandle,
    proposal: Vec<u8>,
    network: Network,
  ) -> Result<SigningSession, MultisigError> {
    let proposal = Proposal::from_bytes(&proposal).map_err(MultisigError::from)?;
    if proposal.network() != MoneroNetwork::from(network) {
      return Err(MultisigError::bad_input(
        "the proposal is for another network",
      ));
    }
    // Nonces are created first and dropped unused if the wallet refuses.
    let (state, preprocess) =
      signing::approve(&keys.0, &proposal, &mut OsRng).map_err(MultisigError::from)?;
    wallet.check_and_track(keys, &proposal)?;
    Ok(SigningSession {
      stage: Some(Stage::Preprocesses(Box::new(state))),
      preprocess,
    })
  }

  /// This signer's preprocess, to broadcast to the other signers.
  #[frb(sync)]
  pub fn preprocess(&self) -> Vec<u8> {
    self.preprocess.clone()
  }

  /// Takes the other signers' preprocesses and returns this signer's share.
  pub fn sign(&mut self, preprocesses: Vec<IndexedBytes>) -> Result<Vec<u8>, MultisigError> {
    let state = match self.stage.take() {
      Some(Stage::Preprocesses(state)) => *state,
      other => {
        self.stage = other;
        return Err(MultisigError::wrong_state());
      }
    };
    let (next, share) = state
      .sign(&to_map(preprocesses)?)
      .map_err(MultisigError::from)?;
    self.stage = Some(Stage::Shares(Box::new(next)));
    Ok(share)
  }

  /// Takes the other signers' shares and returns the signed transaction,
  /// checked to be exactly the proposal.
  pub fn complete(
    &mut self,
    shares: Vec<IndexedBytes>,
  ) -> Result<SignedTransaction, MultisigError> {
    let state = match self.stage.take() {
      Some(Stage::Shares(state)) => *state,
      other => {
        self.stage = other;
        return Err(MultisigError::wrong_state());
      }
    };
    Ok(SignedTransaction(
      state
        .complete(&to_map(shares)?)
        .map_err(MultisigError::from)?,
    ))
  }
}

/// A signed transaction, ready to publish.
#[frb(opaque)]
pub struct SignedTransaction(Transaction);

impl SignedTransaction {
  /// The transaction hash.
  #[frb(sync)]
  pub fn hash(&self) -> Vec<u8> {
    self.0.hash().to_vec()
  }

  /// The serialized transaction.
  #[frb(sync)]
  pub fn to_bytes(&self) -> Vec<u8> {
    self.0.serialize()
  }

  /// Sends the transaction to the node.
  pub async fn publish(
    &self,
    node: impl Fn(NodeRequest) -> DartFnFuture<NodeResponse> + Send + Sync + 'static,
    login: Option<NodeLogin>,
  ) -> Result<(), MultisigError> {
    let daemon = DartTransport::new(node, login).connect().await?;
    daemon
      .publish_transaction(&self.0)
      .await
      .map_err(|error| node_error(format!("{error:?}")))
  }
}

impl From<SigningError> for MultisigError {
  fn from(error: SigningError) -> MultisigError {
    let message = error.to_string();
    let (kind, participant) = match error {
      SigningError::NotEnoughFunds { .. } => (ErrorKind::NotEnoughFunds, None),
      SigningError::MissingSigner(p) | SigningError::UnexpectedSigner(p) => {
        (ErrorKind::Participant, Some(p))
      }
      SigningError::Malformed { signer } | SigningError::InvalidPreprocess { signer } => {
        (ErrorKind::Participant, Some(signer))
      }
      // A share is checked against this signer's view of the preprocesses:
      // if someone showed signers different preprocesses, an honest signer's
      // share fails here. Not proof against that signer.
      SigningError::InvalidShare { .. } => (ErrorKind::Inconsistent, None),
      _ => (ErrorKind::BadInput, None),
    };
    let message = if kind == ErrorKind::Inconsistent {
      super::error::INCONSISTENT.to_owned()
    } else {
      message
    };
    MultisigError {
      kind,
      message,
      participant,
      detail: None,
    }
  }
}
