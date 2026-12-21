//! The group wallet: sync, balance and history (`docs/multisig.md` §6).
//!
//! Every method takes `&self`, so the bridge never takes the handle's write
//! lock. A sync works on a copy of the state and swaps it in at the end; it
//! never holds a lock while it waits for Dart to answer a node request, so
//! the getters below can be called (even synchronously) during a sync.

use std::sync::{
  atomic::{AtomicBool, AtomicU64, Ordering},
  Mutex, MutexGuard, PoisonError,
};

use flutter_rust_bridge::{frb, DartFnFuture};

use monero_multisig_core::{
  signing::{view_pair, Proposal},
  wallet::{GroupWallet, SpendRecord, WalletError},
};
use monero_wallet::ViewPair;

use super::{
  array,
  ceremony::GroupKeysHandle,
  error::{ErrorKind, MultisigError},
  node::{DartTransport, NodeLogin, NodeRequest, NodeResponse},
};

/// A proposal that may still be published.
pub struct PendingProposal {
  /// Its id.
  pub id: Vec<u8>,
  /// What it pays, fee excluded, in atomic units.
  pub payments: u64,
  /// Its fee.
  pub fee: u64,
}

/// The wallet's balance, in atomic units (1 XMR = 10^12).
pub struct Balance {
  /// Everything owned and unspent.
  pub total: u64,
  /// What a new proposal can spend now.
  pub unlocked: u64,
  /// Held by proposals in progress.
  pub reserved: u64,
}

/// An output received by the group.
pub struct ReceivedOutput {
  /// The transaction hash.
  pub transaction: Vec<u8>,
  /// The block it was included in.
  pub block: u64,
  /// The amount, in atomic units.
  pub amount: u64,
  /// True for change from the group's own transaction.
  pub change: bool,
  /// The transaction that spent it, if any.
  pub spent_in: Option<Vec<u8>>,
  /// True if this output is not counted (the burning bug: an earlier output
  /// with the same key exists).
  pub burned: bool,
}

/// A transaction sent by the group.
pub struct SentTransaction {
  /// The transaction hash.
  pub transaction: Vec<u8>,
  /// The block it was included in.
  pub block: u64,
  /// The proposal it came from.
  pub proposal_id: Vec<u8>,
  /// What the payments sent, in atomic units.
  pub payments: u64,
  /// The fee, in atomic units.
  pub fee: u64,
}

/// One of the group's confirmed transactions, as this member can tell
/// another (see [`WalletHandle::learn_spends`]).
pub struct KnownSpend {
  /// The proposal it came from.
  pub proposal_id: Vec<u8>,
  /// The record to send.
  pub record: Vec<u8>,
}

/// What [`WalletHandle::learn_spends`] did.
pub struct LearnReport {
  /// Spends checked against the chain and recorded.
  pub learned: u32,
  /// Spends in blocks not scanned yet: the next sync records them.
  pub watching: u32,
  /// Already known.
  pub known: u32,
  /// Records that do not match the chain or this wallet.
  pub refused: u32,
}

/// What a sync did.
pub struct SyncReport {
  /// Blocks scanned.
  pub scanned: u64,
  /// Blocks undone by a reorganization.
  pub rolled_back: u64,
  /// The last block scanned, if any.
  pub height: Option<u64>,
}

/// The group's wallet on this device.
#[frb(opaque)]
pub struct WalletHandle {
  state: Mutex<GroupWallet>,
  /// Bumped on every change, so a sync never overwrites a change made while
  /// it ran.
  generation: AtomicU64,
  syncing: AtomicBool,
  /// While a sync runs: the last block scanned and the node's tip (0 when
  /// not known yet).
  sync_scanned: AtomicU64,
  sync_tip: AtomicU64,
  view_pair: ViewPair,
}

/// How far a running sync is.
pub struct SyncProgress {
  /// The last block scanned.
  pub scanned: u64,
  /// The node's chain tip.
  pub tip: u64,
}

impl WalletHandle {
  /// A new wallet that starts scanning at `restore_height`: the block height
  /// at which the group was created, or earlier.
  pub fn new(keys: &GroupKeysHandle, restore_height: u64) -> Result<WalletHandle, MultisigError> {
    let view_pair = view_pair(&keys.0).map_err(MultisigError::from)?;
    let wallet = GroupWallet::new(&view_pair, to_usize(restore_height)?);
    Ok(WalletHandle::from_state(wallet, view_pair))
  }

  pub(crate) fn from_state(wallet: GroupWallet, view_pair: ViewPair) -> WalletHandle {
    WalletHandle {
      state: Mutex::new(wallet),
      generation: AtomicU64::new(0),
      syncing: AtomicBool::new(false),
      sync_scanned: AtomicU64::new(0),
      sync_tip: AtomicU64::new(0),
      view_pair,
    }
  }

  pub(crate) fn lock(&self) -> MutexGuard<'_, GroupWallet> {
    self.state.lock().unwrap_or_else(PoisonError::into_inner)
  }

  /// Brings the wallet up to the node's chain. `node` performs each request
  /// (through the app's HTTP client, so through Tor when enabled).
  ///
  /// Refused while another sync of this wallet runs. If the wallet changed
  /// during the sync (a proposal tracked or forgotten), the result is
  /// discarded and the call fails with `wrongState`: sync again.
  pub async fn sync(
    &self,
    node: impl Fn(NodeRequest) -> DartFnFuture<NodeResponse> + Send + Sync + 'static,
    login: Option<NodeLogin>,
  ) -> Result<SyncReport, MultisigError> {
    if self.syncing.swap(true, Ordering::AcqRel) {
      return Err(MultisigError::new(
        ErrorKind::WrongState,
        "a sync is already running".to_owned(),
      ));
    }
    // Frees the slot however the sync ends: result, panic, or a dropped
    // future.
    struct Running<'a>(&'a AtomicBool);
    impl Drop for Running<'_> {
      fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
      }
    }
    let _running = Running(&self.syncing);
    self.sync_tip.store(0, Ordering::Release);
    let result = self.sync_once(node, login).await;
    self.sync_tip.store(0, Ordering::Release);
    result
  }

  /// How far the running sync is, once it knows the node's tip; `None` when
  /// no sync runs or it is still connecting.
  #[frb(sync)]
  pub fn sync_progress(&self) -> Option<SyncProgress> {
    if !self.syncing.load(Ordering::Acquire) {
      return None;
    }
    let tip = self.sync_tip.load(Ordering::Acquire);
    (tip > 0).then(|| SyncProgress {
      scanned: self.sync_scanned.load(Ordering::Acquire),
      tip,
    })
  }

  async fn sync_once(
    &self,
    node: impl Fn(NodeRequest) -> DartFnFuture<NodeResponse> + Send + Sync + 'static,
    login: Option<NodeLogin>,
  ) -> Result<SyncReport, MultisigError> {
    let (generation, mut copy) = {
      let state = self.lock();
      (self.generation.load(Ordering::Acquire), state.clone())
    };
    let transport = DartTransport::new(node, login);
    let daemon = transport.clone().connect().await?;
    // Batched blocks even from nodes that omit prunable hashes.
    let source = crate::blocks::BlockSource::new(daemon, transport);
    let result = copy
      .sync_with_progress(&source, &self.view_pair, |scanned, tip| {
        self.sync_scanned.store(to_u64(scanned), Ordering::Release);
        self.sync_tip.store(to_u64(tip), Ordering::Release);
      })
      .await;
    let mut state = self.lock();
    if self.generation.load(Ordering::Acquire) != generation {
      return Err(MultisigError::new(
        ErrorKind::WrongState,
        "the wallet changed during the sync; sync again".to_owned(),
      ));
    }
    // Kept even when the sync failed part way: blocks are applied whole, so
    // the copy is consistent at the last one, and a long catch-up resumes
    // there instead of starting over.
    *state = copy;
    self.generation.fetch_add(1, Ordering::AcqRel);
    let report = result.map_err(MultisigError::from)?;
    Ok(SyncReport {
      scanned: to_u64(report.scanned),
      rolled_back: to_u64(report.rolled_back),
      height: report.height.map(to_u64),
    })
  }

  /// The last block scanned, if any.
  #[frb(sync)]
  pub fn height(&self) -> Option<u64> {
    self.lock().height().map(to_u64)
  }

  /// The balance.
  #[frb(sync)]
  pub fn balance(&self) -> Balance {
    let balance = self.lock().balance();
    Balance {
      total: balance.total,
      unlocked: balance.unlocked,
      reserved: balance.reserved,
    }
  }

  /// Every output received, oldest first.
  #[frb(sync)]
  pub fn received(&self) -> Vec<ReceivedOutput> {
    self
      .lock()
      .incoming()
      .into_iter()
      .map(|incoming| ReceivedOutput {
        transaction: incoming.transaction.to_vec(),
        block: to_u64(incoming.block),
        amount: incoming.amount,
        change: incoming.change,
        spent_in: incoming.spent.map(|spend| spend.transaction.to_vec()),
        burned: incoming.burned,
      })
      .collect()
  }

  /// Every confirmed transaction the group sent, oldest first.
  #[frb(sync)]
  pub fn sent(&self) -> Vec<SentTransaction> {
    self
      .lock()
      .outgoing()
      .into_iter()
      .map(|outgoing| SentTransaction {
        transaction: outgoing.transaction.to_vec(),
        block: to_u64(outgoing.block),
        proposal_id: outgoing.proposal_id.to_vec(),
        payments: outgoing.payments,
        fee: outgoing.fee,
      })
      .collect()
  }

  /// Reserves a proposal's inputs and watches for its transaction. Done by
  /// `SigningSession.approve`; exposed for proposals received but not
  /// approved.
  pub fn track_proposal(
    &self,
    keys: &GroupKeysHandle,
    proposal: Vec<u8>,
  ) -> Result<(), MultisigError> {
    let proposal = Proposal::from_bytes(&proposal).map_err(MultisigError::from)?;
    self.track(keys, &proposal)
  }

  /// Checks the proposal against this wallet and tracks it, under one lock,
  /// so two approvals at once cannot both pass the checks.
  pub(crate) fn check_and_track(
    &self,
    keys: &GroupKeysHandle,
    proposal: &Proposal,
  ) -> Result<(), MultisigError> {
    let mut wallet = self.lock();
    wallet
      .check_proposal(proposal)
      .map_err(MultisigError::from)?;
    wallet
      .track_proposal(&keys.0, proposal)
      .map_err(MultisigError::from)?;
    // Bumped while the lock is held, so a sync cannot slip in between and
    // overwrite this change.
    self.generation.fetch_add(1, Ordering::AcqRel);
    Ok(())
  }

  pub(crate) fn track(
    &self,
    keys: &GroupKeysHandle,
    proposal: &Proposal,
  ) -> Result<(), MultisigError> {
    let mut wallet = self.lock();
    wallet
      .track_proposal(&keys.0, proposal)
      .map_err(MultisigError::from)?;
    self.generation.fetch_add(1, Ordering::AcqRel);
    Ok(())
  }

  /// The group's confirmed transactions this wallet knows, newest first, as
  /// records for a member that did not take part in them.
  #[frb(sync)]
  pub fn spend_records(&self) -> Vec<KnownSpend> {
    self
      .lock()
      .spend_records()
      .into_iter()
      .map(|record| KnownSpend {
        proposal_id: record.proposal_id().to_vec(),
        record: record.to_bytes(),
      })
      .collect()
  }

  /// Whether this wallet already recorded the proposal's transaction.
  #[frb(sync)]
  pub fn knows_spend(&self, proposal_id: Vec<u8>) -> Result<bool, MultisigError> {
    let id = array(&proposal_id, "proposal id")?;
    Ok(self.lock().knows_spend(&id))
  }

  /// Records spends another member saw, each checked against the chain
  /// through `node` and against this wallet's outputs (see the core's
  /// `GroupWallet::learn_spends`). Malformed records are counted as refused.
  ///
  /// Refused (`wrongState`) while a sync runs, and if the wallet changed
  /// meanwhile: try again.
  pub async fn learn_spends(
    &self,
    records: Vec<Vec<u8>>,
    node: impl Fn(NodeRequest) -> DartFnFuture<NodeResponse> + Send + Sync + 'static,
    login: Option<NodeLogin>,
  ) -> Result<LearnReport, MultisigError> {
    if self.syncing.swap(true, Ordering::AcqRel) {
      return Err(MultisigError::new(
        ErrorKind::WrongState,
        "a sync is running; try again when it ends".to_owned(),
      ));
    }
    struct Running<'a>(&'a AtomicBool);
    impl Drop for Running<'_> {
      fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
      }
    }
    let _running = Running(&self.syncing);
    let mut malformed = 0u32;
    let decoded: Vec<SpendRecord> = records
      .iter()
      .filter_map(|bytes| {
        let record = SpendRecord::from_bytes(bytes).ok();
        if record.is_none() {
          malformed += 1;
        }
        record
      })
      .collect();
    let (generation, mut copy) = {
      let state = self.lock();
      (self.generation.load(Ordering::Acquire), state.clone())
    };
    let transport = DartTransport::new(node, login);
    let daemon = transport.clone().connect().await?;
    let source = crate::blocks::BlockSource::new(daemon, transport);
    let report = copy
      .learn_spends(&source, decoded)
      .await
      .map_err(MultisigError::from)?;
    let mut state = self.lock();
    if self.generation.load(Ordering::Acquire) != generation {
      return Err(MultisigError::new(
        ErrorKind::WrongState,
        "the wallet changed meanwhile; try again".to_owned(),
      ));
    }
    *state = copy;
    self.generation.fetch_add(1, Ordering::AcqRel);
    let count = |value: usize| u32::try_from(value).unwrap_or(u32::MAX);
    Ok(LearnReport {
      learned: count(report.learned),
      watching: count(report.watching),
      known: count(report.known),
      refused: count(report.refused).saturating_add(malformed),
    })
  }

  /// The proposals that may still be published: their inputs are reserved,
  /// and a new proposal must replace them (or they must be released).
  #[frb(sync)]
  pub fn pending(&self) -> Vec<PendingProposal> {
    self
      .lock()
      .pending_proposals()
      .into_iter()
      .map(|(id, payments, fee)| PendingProposal {
        id: id.to_vec(),
        payments,
        fee,
      })
      .collect()
  }

  /// Releases a proposal: its inputs are no longer reserved and it no
  /// longer has to be replaced, but its transaction is still watched for.
  /// Only for a proposal whose transaction cannot be completed (this
  /// member's share never left the device) or that the user gave up
  /// knowingly. True if it was pending.
  pub fn forget_proposal(&self, proposal_id: Vec<u8>) -> Result<bool, MultisigError> {
    let id = array(&proposal_id, "proposal id")?;
    let mut wallet = self.lock();
    let forgotten = wallet.forget_proposal(&id);
    self.generation.fetch_add(1, Ordering::AcqRel);
    Ok(forgotten)
  }
}

impl From<WalletError> for MultisigError {
  fn from(error: WalletError) -> MultisigError {
    let kind = match error {
      WalletError::Interface(_)
      | WalletError::Scan(_)
      | WalletError::InvalidNode(_)
      | WalletError::ReorgTooDeep => ErrorKind::Node,
      WalletError::WrongWallet | WalletError::Proposal(_) | WalletError::Malformed => {
        ErrorKind::BadInput
      }
    };
    MultisigError::new(kind, error.to_string())
  }
}

pub(crate) fn to_usize(value: u64) -> Result<usize, MultisigError> {
  usize::try_from(value).map_err(|_| MultisigError::bad_input("height out of range"))
}

pub(crate) fn to_u64(value: usize) -> u64 {
  u64::try_from(value).unwrap_or(u64::MAX)
}
