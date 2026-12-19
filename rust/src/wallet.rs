//! The group wallet: outputs, spends, balance and history, kept in sync with a
//! node through monero-oxide's interface traits (`docs/multisig.md` §6).
//!
//! The engine is generic over the interface, so the same code runs against a
//! test node or, in the app, through Cake's Tor transport.
//!
//! What the wallet checks instead of trusting the node:
//!
//! - **Chain continuity.** Every block must extend the last block scanned
//!   (number and previous hash). When the node's chain no longer contains the
//!   last scanned block, the wallet looks for the fork among the last
//!   [`MAX_REORG_DEPTH`] blocks, rolls back to it and scans again. A deeper
//!   fork is an error, never a silent continuation.
//! - **`RingCT` output indexes.** The node states the global index of each
//!   block's first `RingCT` output, which the wallet's outputs inherit.
//!   `monero-interface` documents that this claim is unverified and asks callers
//!   to keep their own count. The wallet takes the first claim it sees and
//!   then counts the outputs of every block itself (as `monero-wallet`'s
//!   scanner does); a block whose claim differs is refused.
//! - Transactions are checked against their block by the validated interface
//!   traits.
//!
//! **Spends.** One member cannot compute key images: that needs `t` members.
//! The wallet learns that its outputs were spent from the proposals it is
//! given ([`GroupWallet::track_proposal`]): when a scanned transaction matches
//! a proposal's `Eventuality`, the proposal's inputs are marked spent. Members
//! who were not part of a payment learn it later from a member who was: each
//! confirmed spend becomes a [`SpendRecord`], which
//! [`GroupWallet::learn_spends`] checks against the chain before marking
//! anything spent. A spend by members who hide it from everyone stays
//! invisible until key images are computed jointly, which is not implemented.
//!
//! **Repeated one-time keys** (the "burning bug"): outputs sharing a one-time
//! key share one key image, so only one of them can ever be spent. They count
//! once, with the largest amount. Every member knows the private view key, so
//! any member can mint such a duplicate (copying a real output's transaction
//! key and one-time key); [`GroupWallet::check_proposal`] makes sure a proposal
//! only ever spends the output the wallet counts.
//!
//! **Pending proposals.** A tracked proposal that has not confirmed, was not
//! released, and none of whose inputs was spent by another transaction may
//! still be published. Its inputs are reserved, and a new proposal is only
//! approved if it conflicts with every pending one (spends at least one of its
//! inputs), so at most one of them can ever confirm: a "retry" cannot pay
//! twice. A released proposal no longer reserves anything but is still
//! watched, so its spend is seen if it is published after all. Once a spend
//! has appeared on chain, undoing its block reserves the inputs again even
//! for a member who learned of the spend from another member.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use thiserror::Error;

use monero_wallet::{
  interface::{ProvidesBlockchain, ProvidesScannableBlocks, ScannableBlock},
  send::Eventuality,
  transaction::{Input, Timelock, Transaction},
  Scanner, ViewPair, WalletOutput, DEFAULT_LOCK_WINDOW,
};

use crate::{
  ceremony::GroupKeys,
  signing::{build, summarize, Proposal},
};

/// How many recent blocks the wallet remembers to detect and undo a
/// reorganization.
pub const MAX_REORG_DEPTH: usize = 100;
const SYNC_BATCH: usize = 100;
const STATE_VERSION: u8 = 2;

/// Why a wallet operation failed. A failed sync leaves the wallet at the last
/// block it fully applied.
#[derive(Clone, PartialEq, Eq, Debug, Error)]
pub enum WalletError {
  /// The view pair is not this wallet's.
  #[error("the view pair does not belong to this wallet")]
  WrongWallet,
  /// The node or transport failed.
  #[error("interface error: {0}")]
  Interface(String),
  /// `monero-wallet` could not scan a block (for example, an unsupported hard
  /// fork).
  #[error("scan error: {0}")]
  Scan(String),
  /// The node's data contradicts the chain already scanned. Use another node.
  #[error("inconsistent node: {0}")]
  InvalidNode(&'static str),
  /// The chain forked below the remembered blocks: rescan from the restore
  /// height.
  #[error("reorganization deeper than {MAX_REORG_DEPTH} blocks")]
  ReorgTooDeep,
  /// A proposal could not be tracked.
  #[error("proposal error: {0}")]
  Proposal(String),
  /// Stored wallet state that does not decode.
  #[error("malformed wallet state")]
  Malformed,
}

/// Where and when an output was spent.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Spend {
  /// The spending transaction.
  pub transaction: [u8; 32],
  /// The block that contains it.
  pub block: usize,
}

/// Balances in atomic units.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Balance {
  /// Every unspent output.
  pub total: u64,
  /// Unspent outputs spendable in the next block and not reserved by a
  /// proposal.
  pub unlocked: u64,
  /// Unspent outputs used by proposals that have not confirmed.
  pub reserved: u64,
}

/// One output the group received.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Incoming {
  /// The transaction that created it.
  pub transaction: [u8; 32],
  /// Its index in that transaction.
  pub index_in_transaction: u64,
  /// The block that contains it.
  pub block: usize,
  /// Its amount.
  pub amount: u64,
  /// Whether it is change from one of the group's own transactions.
  pub change: bool,
  /// Where it was spent, if it was.
  pub spent: Option<Spend>,
  /// Whether it repeats the one-time key of a larger output (and can never
  /// be spent).
  pub burned: bool,
}

/// One of the group's own transactions, confirmed on chain.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Outgoing {
  /// The transaction.
  pub transaction: [u8; 32],
  /// The block that contains it.
  pub block: usize,
  /// The proposal it came from.
  pub proposal_id: [u8; 32],
  /// What it paid to its recipients.
  pub payments: u64,
  /// The fee.
  pub fee: u64,
}

/// What one call to [`GroupWallet::sync`] did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SyncReport {
  /// Blocks scanned.
  pub scanned: usize,
  /// Blocks undone because of a reorganization.
  pub rolled_back: usize,
  /// The last block scanned.
  pub height: Option<usize>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct ScannedBlock {
  number: usize,
  hash: [u8; 32],
  timestamp: u64,
  /// The global index the next block's first `RingCT` output must have, once
  /// known.
  next_ringct_index: Option<u64>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
struct Owned {
  output: WalletOutput,
  block: usize,
  spent: Option<Spend>,
}

/// The most spend records [`GroupWallet::learn_spends`] takes at once.
pub const MAX_SPEND_RECORDS: usize = 256;

/// One of the group's confirmed transactions, as a member that saw it tells
/// a member that did not (see [`GroupWallet::learn_spends`]). Nothing in it is
/// secret to members: the `Eventuality` describes the transaction's outputs,
/// which only the group's view key can read.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SpendRecord {
  proposal_id: [u8; 32],
  eventuality: Eventuality,
  input_keys: Vec<[u8; 32]>,
  payments: u64,
  fee: u64,
  spend: Spend,
}

impl SpendRecord {
  /// The proposal the transaction came from.
  #[must_use]
  pub fn proposal_id(&self) -> [u8; 32] {
    self.proposal_id
  }

  /// Where the transaction confirmed.
  #[must_use]
  pub fn spend(&self) -> Spend {
    self.spend
  }

  /// The encoding sent between members.
  #[must_use]
  pub fn to_bytes(&self) -> Vec<u8> {
    let mut bytes = vec![1u8];
    bytes.extend_from_slice(&self.proposal_id);
    put_bytes(&mut bytes, &self.eventuality.serialize());
    put_u64(&mut bytes, self.input_keys.len());
    for key in &self.input_keys {
      bytes.extend_from_slice(key);
    }
    bytes.extend_from_slice(&self.payments.to_le_bytes());
    bytes.extend_from_slice(&self.fee.to_le_bytes());
    bytes.extend_from_slice(&self.spend.transaction);
    put_u64(&mut bytes, self.spend.block);
    bytes
  }

  /// Decodes [`SpendRecord::to_bytes`].
  ///
  /// # Errors
  ///
  /// [`WalletError::Malformed`] for anything that does not decode exactly.
  pub fn from_bytes(bytes: &[u8]) -> Result<SpendRecord, WalletError> {
    let mut reader = Reader(bytes);
    if reader.array::<1>()?[0] != 1 {
      return Err(WalletError::Malformed);
    }
    let proposal_id = reader.array()?;
    let mut field = reader.bytes()?;
    let eventuality = Eventuality::read(&mut field).map_err(|_| WalletError::Malformed)?;
    if !field.is_empty() {
      return Err(WalletError::Malformed);
    }
    let count = reader.count(usize::from(u16::MAX))?;
    if count == 0 {
      return Err(WalletError::Malformed);
    }
    let mut input_keys = Vec::with_capacity(count);
    for _ in 0..count {
      input_keys.push(reader.array()?);
    }
    let payments = u64::from_le_bytes(reader.array()?);
    let fee = u64::from_le_bytes(reader.array()?);
    let transaction = reader.array()?;
    let block = reader.usize()?;
    if !reader.0.is_empty() {
      return Err(WalletError::Malformed);
    }
    Ok(SpendRecord {
      proposal_id,
      eventuality,
      input_keys,
      payments,
      fee,
      spend: Spend { transaction, block },
    })
  }
}

/// What [`GroupWallet::learn_spends`] did with the records it was given.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct LearnReport {
  /// Spends checked against the chain and recorded.
  pub learned: usize,
  /// Spends in blocks this wallet has not scanned yet: watched, and recorded
  /// by the next sync if the chain has them.
  pub watching: usize,
  /// Records already known.
  pub known: usize,
  /// Records that do not match the chain or this wallet's outputs.
  pub refused: usize,
}

#[derive(Clone, PartialEq, Eq, Debug)]
struct Tracked {
  eventuality: Eventuality,
  input_keys: Vec<[u8; 32]>,
  payments: u64,
  fee: u64,
  confirmed: Option<Spend>,
  /// Released by the member: no longer reserves its inputs, still watched.
  released: bool,
}

/// The state of one member's view of the group wallet. It holds amounts and
/// history: store it sealed, like the keys.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct GroupWallet {
  spend_key: [u8; 32],
  view_key: [u8; 32],
  restore_height: usize,
  recent: VecDeque<ScannedBlock>,
  outputs: BTreeMap<([u8; 32], u64), Owned>,
  tracked: BTreeMap<[u8; 32], Tracked>,
}

impl GroupWallet {
  /// A wallet for `view_pair` that starts scanning at `restore_height`, the
  /// first block that may contain its outputs (for a new group: the chain
  /// height when the group was created).
  #[must_use]
  pub fn new(view_pair: &ViewPair, restore_height: usize) -> GroupWallet {
    GroupWallet {
      spend_key: view_pair.spend().compress().to_bytes(),
      view_key: view_pair.view().compress().to_bytes(),
      restore_height,
      recent: VecDeque::new(),
      outputs: BTreeMap::new(),
      tracked: BTreeMap::new(),
    }
  }

  /// The last block scanned, if any.
  #[must_use]
  pub fn height(&self) -> Option<usize> {
    self.recent.back().map(|block| block.number)
  }

  /// Brings the wallet to the node's tip, undoing a reorganization first if
  /// the node's chain no longer contains the last block scanned.
  ///
  /// # Errors
  ///
  /// [`WalletError::WrongWallet`], [`WalletError::Interface`],
  /// [`WalletError::Scan`], [`WalletError::InvalidNode`] or
  /// [`WalletError::ReorgTooDeep`]. Blocks applied before the error are kept.
  pub async fn sync<R: ProvidesScannableBlocks + ProvidesBlockchain>(
    &mut self,
    rpc: &R,
    view_pair: &ViewPair,
  ) -> Result<SyncReport, WalletError> {
    self.sync_with_progress(rpc, view_pair, |_, _| {}).await
  }

  /// [`GroupWallet::sync`], calling `progress(last_scanned, tip)` once the
  /// tip is known and after every batch of blocks.
  ///
  /// # Errors
  ///
  /// As [`GroupWallet::sync`].
  pub async fn sync_with_progress<R: ProvidesScannableBlocks + ProvidesBlockchain>(
    &mut self,
    rpc: &R,
    view_pair: &ViewPair,
    mut progress: impl FnMut(usize, usize),
  ) -> Result<SyncReport, WalletError> {
    self.check_view_pair(view_pair)?;
    let tip = rpc.latest_block_number().await.map_err(interface)?;

    let mut rolled_back = 0;
    if let Some(last) = self.recent.back().copied() {
      if !on_chain(rpc, &last, tip).await? {
        let mut fork = None;
        for block in self.recent.iter().rev() {
          if on_chain(rpc, block, tip).await? {
            fork = Some(block.number);
            break;
          }
        }
        let fork = fork.ok_or(WalletError::ReorgTooDeep)?;
        rolled_back = last.number - fork;
        self.rollback_to(fork);
      }
    }

    let mut scanner = Scanner::new(view_pair.clone());
    let mut blocks_scanned = 0;
    progress(self.next_block().saturating_sub(1), tip);
    loop {
      let next = self.next_block();
      if next > tip {
        break;
      }
      let end = tip.min(next.saturating_add(SYNC_BATCH - 1));
      let blocks = rpc
        .contiguous_scannable_blocks(next..=end)
        .await
        .map_err(interface)?;
      if blocks.len() != end - next + 1 {
        return Err(WalletError::InvalidNode(
          "the node returned the wrong number of blocks",
        ));
      }
      for block in blocks {
        self.apply(&mut scanner, block)?;
        blocks_scanned += 1;
      }
      progress(end, tip);
    }
    Ok(SyncReport {
      scanned: blocks_scanned,
      rolled_back,
      height: self.height(),
    })
  }

  /// Applies the next block, for callers that fetch blocks themselves.
  ///
  /// # Errors
  ///
  /// [`WalletError::WrongWallet`], [`WalletError::InvalidNode`] if the block
  /// does not extend the scanned chain or its `RingCT` index is wrong, or
  /// [`WalletError::Scan`]. A refused block changes nothing.
  pub fn apply_block(
    &mut self,
    view_pair: &ViewPair,
    block: ScannableBlock,
  ) -> Result<(), WalletError> {
    self.check_view_pair(view_pair)?;
    self.apply(&mut Scanner::new(view_pair.clone()), block)
  }

  /// Starts watching for a proposal's transaction. Every member should track
  /// every proposal it receives, signer or not.
  ///
  /// # Errors
  ///
  /// [`WalletError::Proposal`] if the proposal cannot be rebuilt for this
  /// group.
  pub fn track_proposal(
    &mut self,
    keys: &GroupKeys,
    proposal: &Proposal,
  ) -> Result<(), WalletError> {
    let summary =
      summarize(keys, proposal).map_err(|error| WalletError::Proposal(error.to_string()))?;
    let signable =
      build(keys, proposal).map_err(|error| WalletError::Proposal(error.to_string()))?;
    let payments = summary
      .payments
      .iter()
      .try_fold(0u64, |total, (_, amount)| total.checked_add(*amount))
      .ok_or(WalletError::Proposal(String::from(
        "payment amounts overflow",
      )))?;
    // Tracking again (approving again) makes a released proposal pending
    // again: it may now be completed and published.
    self
      .tracked
      .entry(proposal.id())
      .and_modify(|tracked| {
        if tracked.confirmed.is_none() {
          tracked.released = false;
        }
      })
      .or_insert(Tracked {
        eventuality: Eventuality::from(signable),
        input_keys: proposal.input_keys(),
        payments,
        fee: summary.fee,
        confirmed: None,
        released: false,
      });
    Ok(())
  }

  /// Releases a proposal that has not confirmed: its inputs are no longer
  /// reserved and it no longer constrains new proposals. It is still watched,
  /// so if its transaction is published after all, the spend is recorded.
  /// Only release a proposal whose transaction cannot be completed (this
  /// member's share never left the device) or that the user gave up knowingly.
  /// Returns whether it was pending.
  pub fn forget_proposal(&mut self, proposal_id: &[u8; 32]) -> bool {
    let pending = self
      .tracked
      .get(proposal_id)
      .is_some_and(|tracked| self.is_pending(tracked));
    if let Some(tracked) = self.tracked.get_mut(proposal_id) {
      if tracked.confirmed.is_none() {
        tracked.released = true;
      }
    }
    pending
  }

  /// The group's transactions this wallet saw confirmed, as records for
  /// other members, newest first.
  #[must_use]
  pub fn spend_records(&self) -> Vec<SpendRecord> {
    let mut records: Vec<SpendRecord> = self
      .tracked
      .iter()
      .filter_map(|(id, tracked)| {
        tracked.confirmed.map(|spend| SpendRecord {
          proposal_id: *id,
          eventuality: tracked.eventuality.clone(),
          input_keys: tracked.input_keys.clone(),
          payments: tracked.payments,
          fee: tracked.fee,
          spend,
        })
      })
      .collect();
    records
      .sort_by_key(|record| core::cmp::Reverse((record.spend.block, record.spend.transaction)));
    records
  }

  /// Whether this wallet already recorded the proposal's transaction.
  #[must_use]
  pub fn knows_spend(&self, proposal_id: &[u8; 32]) -> bool {
    self
      .tracked
      .get(proposal_id)
      .is_some_and(|tracked| tracked.confirmed.is_some())
  }

  /// Records spends another member saw: payments this member did not take
  /// part in. Nothing is taken on trust from the other member:
  ///
  /// - for a block this wallet has scanned, the node's block must be the one
  ///   scanned (when it is still remembered) and contain the transaction;
  /// - the transaction must match the record's `Eventuality`, which commits
  ///   to its outputs;
  /// - every input the record names must be an output of this wallet that
  ///   one of the transaction's rings references.
  ///
  /// A record for a block not scanned yet is watched, without reserving
  /// anything, and the next sync records it if the chain contains it.
  ///
  /// What remains is trust in the node, as for every received output, and
  /// that a member could make this wallet show an output as spent in a
  /// transaction of its own that used the output as a decoy; that changes
  /// what is shown, never what can be spent.
  ///
  /// # Errors
  ///
  /// [`WalletError::Interface`] or [`WalletError::InvalidNode`] if the node
  /// fails, and [`WalletError::Proposal`] for more than [`MAX_SPEND_RECORDS`]
  /// records. Records checked before the error are kept.
  pub async fn learn_spends<R: ProvidesScannableBlocks>(
    &mut self,
    rpc: &R,
    records: Vec<SpendRecord>,
  ) -> Result<LearnReport, WalletError> {
    if records.len() > MAX_SPEND_RECORDS {
      return Err(WalletError::Proposal(String::from(
        "too many spend records",
      )));
    }
    let mut report = LearnReport::default();
    for record in records {
      if self.knows_spend(&record.proposal_id) {
        report.known += 1;
        continue;
      }
      if record.spend.block < self.restore_height {
        // Before the group existed: none of its outputs can be there.
        report.refused += 1;
        continue;
      }
      if self
        .height()
        .is_none_or(|height| record.spend.block > height)
      {
        self.watch(&record);
        report.watching += 1;
        continue;
      }
      let blocks = rpc
        .contiguous_scannable_blocks(record.spend.block..=record.spend.block)
        .await
        .map_err(interface)?;
      let [block] = blocks.as_slice() else {
        return Err(WalletError::InvalidNode(
          "the node returned the wrong number of blocks",
        ));
      };
      if self.check_spend(&record, block) {
        self.watch(&record);
        self.record_spend(&record.proposal_id, record.spend);
        report.learned += 1;
      } else {
        report.refused += 1;
      }
    }
    Ok(report)
  }

  /// Whether `block` confirms `record` against this wallet (see
  /// [`GroupWallet::learn_spends`]).
  fn check_spend(&self, record: &SpendRecord, block: &ScannableBlock) -> bool {
    if block.block.number() != record.spend.block {
      return false;
    }
    if let Some(remembered) = self.recent.iter().find(|b| b.number == record.spend.block) {
      if remembered.hash != block.block.hash() {
        return false;
      }
    }
    let Some(transaction) = block
      .block
      .transactions
      .iter()
      .position(|hash| *hash == record.spend.transaction)
      .and_then(|position| block.transactions.get(position))
    else {
      return false;
    };
    if !record.eventuality.matches(transaction) {
      return false;
    }
    let mut referenced = BTreeSet::new();
    for input in &transaction.prefix().inputs {
      if let Input::ToKey { key_offsets, .. } = input {
        let mut position: u64 = 0;
        for offset in key_offsets {
          let Some(next) = position.checked_add(*offset) else {
            return false;
          };
          position = next;
          referenced.insert(position);
        }
      }
    }
    let counted: BTreeMap<[u8; 32], &Owned> = self
      .countable()
      .into_iter()
      .map(|owned| (key_of(&owned.output), owned))
      .collect();
    record.input_keys.iter().all(|key| {
      counted
        .get(key)
        .is_some_and(|owned| referenced.contains(&owned.output.index_on_blockchain()))
    })
  }

  /// Watches a record's transaction without reserving its inputs.
  fn watch(&mut self, record: &SpendRecord) {
    self.tracked.entry(record.proposal_id).or_insert(Tracked {
      eventuality: record.eventuality.clone(),
      input_keys: record.input_keys.clone(),
      payments: record.payments,
      fee: record.fee,
      confirmed: None,
      released: true,
    });
  }

  /// Marks a tracked proposal confirmed by `spend`, and its inputs spent.
  fn record_spend(&mut self, proposal_id: &[u8; 32], spend: Spend) {
    let Some(tracked) = self.tracked.get_mut(proposal_id) else {
      return;
    };
    if tracked.confirmed.is_some() {
      return;
    }
    tracked.confirmed = Some(spend);
    let keys: BTreeSet<[u8; 32]> = tracked.input_keys.iter().copied().collect();
    for owned in self.outputs.values_mut() {
      if owned.spent.is_none() && keys.contains(&key_of(&owned.output)) {
        owned.spent = Some(spend);
      }
    }
  }

  /// Checks a proposal against this wallet before this member approves it.
  ///
  /// Every input must be the output this wallet counts for its one-time key
  /// (same position on chain, same commitment and key offset, the real ring
  /// member), unspent and unlocked; no input may repeat. And the proposal
  /// must conflict with every other pending proposal, so that at most one of
  /// them can confirm.
  ///
  /// # Errors
  ///
  /// [`WalletError::Proposal`] saying which rule failed.
  pub fn check_proposal(&self, proposal: &Proposal) -> Result<(), WalletError> {
    let refuse = |reason: &str| Err(WalletError::Proposal(reason.to_owned()));
    let counted: BTreeMap<[u8; 32], &Owned> = self
      .countable()
      .into_iter()
      .map(|owned| (key_of(&owned.output), owned))
      .collect();
    let mut seen = BTreeSet::new();
    for input in proposal.inputs() {
      let key = input.key().compress().to_bytes();
      if !seen.insert(key) {
        return refuse("an input is spent twice");
      }
      let Some(owned) = counted.get(&key) else {
        return refuse("an input is not an output of this wallet (sync first)");
      };
      let output = &owned.output;
      if input.commitment().amount != output.commitment().amount
        || input.commitment().mask != output.commitment().mask
        || input.key_offset() != output.key_offset()
      {
        return refuse("an input does not match this wallet's output");
      }
      // The ring member actually spent must be this wallet's output: a
      // duplicate of its one-time key elsewhere on chain would burn it.
      let decoys = input.decoys();
      let real = usize::from(decoys.signer_index());
      let mut position: Option<u64> = None;
      for (m, offset) in decoys.offsets().iter().enumerate() {
        position = Some(match position {
          None => *offset,
          Some(previous) => previous
            .checked_add(*offset)
            .ok_or(WalletError::Proposal(String::from("invalid ring")))?,
        });
        if m == real {
          break;
        }
      }
      let member = decoys.ring().get(real);
      if position != Some(output.index_on_blockchain())
        || member.map(|m| m[0].compress().to_bytes()) != Some(key)
        || member.map(|m| m[1].compress().to_bytes())
          != Some(output.commitment().commit().compress().to_bytes())
      {
        return refuse("an input is not the output this wallet holds for its key");
      }
      if owned.spent.is_some() {
        return refuse("an input is already spent");
      }
      if !self.is_unlocked(owned) {
        return refuse("an input is still locked");
      }
    }
    let id = proposal.id();
    for (other, tracked) in &self.tracked {
      if *other == id || !self.is_pending(tracked) {
        continue;
      }
      if !tracked.input_keys.iter().any(|key| seen.contains(key)) {
        return refuse(
          "another proposal is still pending and could be published: a new proposal must \
           replace it (spend one of its inputs), or it must be released first",
        );
      }
    }
    Ok(())
  }

  /// For each pending proposal, the largest of its inputs that is still
  /// spendable: a new proposal that includes them replaces every pending one.
  ///
  /// # Errors
  ///
  /// [`WalletError::Proposal`] if a pending proposal has no spendable input
  /// right now (for example, re-locked by a chain reorganization): no new
  /// proposal could replace it, so none could be approved. Wait for its
  /// inputs to unlock, or release it.
  pub fn replacement_inputs(&self) -> Result<Vec<WalletOutput>, WalletError> {
    let counted: BTreeMap<[u8; 32], &Owned> = self
      .countable()
      .into_iter()
      .map(|owned| (key_of(&owned.output), owned))
      .collect();
    let mut chosen: BTreeMap<[u8; 32], WalletOutput> = BTreeMap::new();
    for tracked in self.tracked.values().filter(|t| self.is_pending(t)) {
      if tracked
        .input_keys
        .iter()
        .any(|key| chosen.contains_key(key))
      {
        continue;
      }
      let best = tracked
        .input_keys
        .iter()
        .filter_map(|key| counted.get(key))
        .filter(|owned| owned.spent.is_none() && self.is_unlocked(owned))
        .max_by_key(|owned| owned.output.commitment().amount);
      let Some(owned) = best else {
        return Err(WalletError::Proposal(String::from(
          "a pending proposal cannot be replaced right now: its inputs are locked or gone \
           (wait for them to unlock, or release it)",
        )));
      };
      chosen.insert(key_of(&owned.output), owned.output.clone());
    }
    Ok(chosen.into_values().collect())
  }

  /// The proposals that may still be published (see [`GroupWallet::check_proposal`]),
  /// as (id, payments, fee).
  #[must_use]
  pub fn pending_proposals(&self) -> Vec<([u8; 32], u64, u64)> {
    self
      .tracked
      .iter()
      .filter(|(_, tracked)| self.is_pending(tracked))
      .map(|(id, tracked)| (*id, tracked.payments, tracked.fee))
      .collect()
  }

  /// Whether a tracked proposal may still be published: not confirmed, not
  /// released, and none of its inputs spent by another transaction.
  fn is_pending(&self, tracked: &Tracked) -> bool {
    tracked.confirmed.is_none()
      && !tracked.released
      && !self
        .outputs
        .values()
        .any(|owned| owned.spent.is_some() && tracked.input_keys.contains(&key_of(&owned.output)))
  }

  /// The wallet's balances, as of the last block scanned.
  #[must_use]
  pub fn balance(&self) -> Balance {
    let reserved_keys = self.reserved_keys();
    let mut balance = Balance::default();
    for owned in self.countable() {
      if owned.spent.is_some() {
        continue;
      }
      let amount = owned.output.commitment().amount;
      balance.total = balance.total.saturating_add(amount);
      if reserved_keys.contains(&key_of(&owned.output)) {
        balance.reserved = balance.reserved.saturating_add(amount);
      } else if self.is_unlocked(owned) {
        balance.unlocked = balance.unlocked.saturating_add(amount);
      }
    }
    balance
  }

  /// The outputs a new proposal may spend: unspent, unlocked for the next
  /// block, counted (not burned) and not reserved by another proposal.
  #[must_use]
  pub fn spendable(&self) -> Vec<WalletOutput> {
    let reserved_keys = self.reserved_keys();
    self
      .countable()
      .into_iter()
      .filter(|owned| {
        owned.spent.is_none()
          && self.is_unlocked(owned)
          && !reserved_keys.contains(&key_of(&owned.output))
      })
      .map(|owned| owned.output.clone())
      .collect()
  }

  /// Every output received, oldest first.
  #[must_use]
  pub fn incoming(&self) -> Vec<Incoming> {
    let counted: BTreeSet<([u8; 32], u64)> = self
      .countable()
      .iter()
      .map(|owned| {
        (
          owned.output.transaction(),
          owned.output.index_in_transaction(),
        )
      })
      .collect();
    let own_transactions: BTreeSet<[u8; 32]> = self
      .tracked
      .values()
      .filter_map(|tracked| tracked.confirmed.map(|spend| spend.transaction))
      .collect();
    let mut incoming: Vec<Incoming> = self
      .outputs
      .iter()
      .map(|(id, owned)| Incoming {
        transaction: id.0,
        index_in_transaction: id.1,
        block: owned.block,
        amount: owned.output.commitment().amount,
        change: own_transactions.contains(&id.0),
        spent: owned.spent,
        burned: !counted.contains(id),
      })
      .collect();
    incoming.sort_by_key(|entry| (entry.block, entry.transaction, entry.index_in_transaction));
    incoming
  }

  /// The group's own transactions that confirmed, oldest first.
  #[must_use]
  pub fn outgoing(&self) -> Vec<Outgoing> {
    let mut outgoing: Vec<Outgoing> = self
      .tracked
      .iter()
      .filter_map(|(id, tracked)| {
        tracked.confirmed.map(|spend| Outgoing {
          transaction: spend.transaction,
          block: spend.block,
          proposal_id: *id,
          payments: tracked.payments,
          fee: tracked.fee,
        })
      })
      .collect();
    outgoing.sort_by_key(|entry| (entry.block, entry.transaction));
    outgoing
  }

  /// The versioned encoding, to store sealed.
  #[must_use]
  pub fn to_bytes(&self) -> Vec<u8> {
    let mut bytes = vec![STATE_VERSION];
    bytes.extend_from_slice(&self.spend_key);
    bytes.extend_from_slice(&self.view_key);
    put_u64(&mut bytes, self.restore_height);
    put_u64(&mut bytes, self.recent.len());
    for block in &self.recent {
      put_u64(&mut bytes, block.number);
      bytes.extend_from_slice(&block.hash);
      bytes.extend_from_slice(&block.timestamp.to_le_bytes());
      put_option(&mut bytes, block.next_ringct_index);
    }
    put_u64(&mut bytes, self.outputs.len());
    for owned in self.outputs.values() {
      put_bytes(&mut bytes, &owned.output.serialize());
      put_u64(&mut bytes, owned.block);
      put_spend(&mut bytes, owned.spent);
    }
    put_u64(&mut bytes, self.tracked.len());
    for (id, tracked) in &self.tracked {
      bytes.extend_from_slice(id);
      put_bytes(&mut bytes, &tracked.eventuality.serialize());
      put_u64(&mut bytes, tracked.input_keys.len());
      for key in &tracked.input_keys {
        bytes.extend_from_slice(key);
      }
      bytes.extend_from_slice(&tracked.payments.to_le_bytes());
      bytes.extend_from_slice(&tracked.fee.to_le_bytes());
      put_spend(&mut bytes, tracked.confirmed);
      bytes.push(u8::from(tracked.released));
    }
    bytes
  }

  /// Decodes [`GroupWallet::to_bytes`].
  ///
  /// # Errors
  ///
  /// [`WalletError::Malformed`] for anything that does not decode exactly.
  pub fn from_bytes(bytes: &[u8]) -> Result<GroupWallet, WalletError> {
    let mut reader = Reader(bytes);
    // Version 1 had no released flag.
    let version = reader.array::<1>()?[0];
    if version != 1 && version != STATE_VERSION {
      return Err(WalletError::Malformed);
    }
    let spend_key = reader.array()?;
    let view_key = reader.array()?;
    let restore_height = reader.usize()?;

    let count = reader.count(MAX_REORG_DEPTH)?;
    let mut recent = VecDeque::with_capacity(count);
    for _ in 0..count {
      recent.push_back(ScannedBlock {
        number: reader.usize()?,
        hash: reader.array()?,
        timestamp: u64::from_le_bytes(reader.array()?),
        next_ringct_index: reader.option()?,
      });
    }

    let count = reader.count(usize::MAX)?;
    let mut outputs = BTreeMap::new();
    for _ in 0..count {
      let mut field = reader.bytes()?;
      let output = WalletOutput::read(&mut field).map_err(|_| WalletError::Malformed)?;
      if !field.is_empty() {
        return Err(WalletError::Malformed);
      }
      let block = reader.usize()?;
      let spent = reader.spend()?;
      outputs.insert(
        (output.transaction(), output.index_in_transaction()),
        Owned {
          output,
          block,
          spent,
        },
      );
    }

    let count = reader.count(usize::MAX)?;
    let mut tracked = BTreeMap::new();
    for _ in 0..count {
      let id = reader.array()?;
      let mut field = reader.bytes()?;
      let eventuality = Eventuality::read(&mut field).map_err(|_| WalletError::Malformed)?;
      if !field.is_empty() {
        return Err(WalletError::Malformed);
      }
      let keys = reader.count(usize::from(u16::MAX))?;
      let mut input_keys = Vec::with_capacity(keys);
      for _ in 0..keys {
        input_keys.push(reader.array()?);
      }
      let payments = u64::from_le_bytes(reader.array()?);
      let fee = u64::from_le_bytes(reader.array()?);
      let confirmed = reader.spend()?;
      let released = match version {
        1 => false,
        _ => match reader.array::<1>()?[0] {
          0 => false,
          1 => true,
          _ => return Err(WalletError::Malformed),
        },
      };
      tracked.insert(
        id,
        Tracked {
          eventuality,
          input_keys,
          payments,
          fee,
          confirmed,
          released,
        },
      );
    }
    if !reader.0.is_empty() {
      return Err(WalletError::Malformed);
    }
    Ok(GroupWallet {
      spend_key,
      view_key,
      restore_height,
      recent,
      outputs,
      tracked,
    })
  }

  /// Checks the public identity of a stored wallet before exposing its state.
  ///
  /// # Errors
  ///
  /// Returns [`WalletError::WrongWallet`] for a different group.
  pub fn check_view_pair(&self, view_pair: &ViewPair) -> Result<(), WalletError> {
    if view_pair.spend().compress().to_bytes() == self.spend_key
      && view_pair.view().compress().to_bytes() == self.view_key
    {
      Ok(())
    } else {
      Err(WalletError::WrongWallet)
    }
  }

  fn next_block(&self) -> usize {
    self
      .height()
      .map_or(self.restore_height, |height| height + 1)
  }

  /// Applies one block, or changes nothing if it is refused.
  fn apply(&mut self, scanner: &mut Scanner, block: ScannableBlock) -> Result<(), WalletError> {
    let number = block.block.number();
    let hash = block.block.hash();
    match self.recent.back() {
      Some(last) => {
        if number != last.number + 1 || block.block.header.previous != last.hash {
          return Err(WalletError::InvalidNode(
            "the block does not extend the scanned chain",
          ));
        }
      }
      None => {
        if number != self.restore_height {
          return Err(WalletError::InvalidNode(
            "the first block is not the restore height",
          ));
        }
      }
    }

    let outputs_in_block = ringct_outputs(&block)?;
    let expected = self.recent.back().and_then(|last| last.next_ringct_index);
    let next_ringct_index = match (block.output_index_for_first_ringct_output, expected) {
      (Some(first), Some(expected)) if first != expected => {
        return Err(WalletError::InvalidNode(
          "the RingCT output index does not match the scanned chain",
        ));
      }
      (Some(first), _) => Some(
        first
          .checked_add(outputs_in_block)
          .ok_or(WalletError::InvalidNode("RingCT output index overflow"))?,
      ),
      (None, _) if outputs_in_block > 0 => {
        return Err(WalletError::InvalidNode(
          "a block with RingCT outputs has no index",
        ));
      }
      (None, expected) => expected,
    };

    // Transactions of tracked proposals.
    let mut confirmed = Vec::new();
    for (transaction_hash, transaction) in block.block.transactions.iter().zip(&block.transactions)
    {
      for (id, tracked) in &self.tracked {
        if tracked.confirmed.is_none() && tracked.eventuality.matches(transaction) {
          confirmed.push((
            *id,
            Spend {
              transaction: *transaction_hash,
              block: number,
            },
          ));
        }
      }
    }

    let timestamp = block.block.header.timestamp;
    let found = scanner
      .scan(block)
      .map_err(|error| WalletError::Scan(error.to_string()))?
      .ignore_additional_timelock();

    // Nothing has changed so far: apply everything at once.
    for (id, spend) in confirmed {
      self.record_spend(&id, spend);
    }
    for output in found {
      self.outputs.insert(
        (output.transaction(), output.index_in_transaction()),
        Owned {
          output,
          block: number,
          spent: None,
        },
      );
    }
    self.recent.push_back(ScannedBlock {
      number,
      hash,
      timestamp,
      next_ringct_index,
    });
    while self.recent.len() > MAX_REORG_DEPTH {
      self.recent.pop_front();
    }
    Ok(())
  }

  /// Undoes every block after `fork`.
  fn rollback_to(&mut self, fork: usize) {
    self.outputs.retain(|_, owned| owned.block <= fork);
    for owned in self.outputs.values_mut() {
      if owned.spent.is_some_and(|spend| spend.block > fork) {
        owned.spent = None;
      }
    }
    for tracked in self.tracked.values_mut() {
      if tracked.confirmed.is_some_and(|spend| spend.block > fork) {
        tracked.confirmed = None;
        // A confirmed transaction can be included again. This also applies
        // to an observer who only watched the proposal before confirmation,
        // and to wallets saved before this rollback rule was introduced.
        tracked.released = false;
      }
    }
    while self.recent.back().is_some_and(|block| block.number > fork) {
      self.recent.pop_back();
    }
  }

  /// The outputs that count: for each one-time key, the one with the largest
  /// amount.
  fn countable(&self) -> Vec<&Owned> {
    let mut best: BTreeMap<[u8; 32], &Owned> = BTreeMap::new();
    for owned in self.outputs.values() {
      let key = key_of(&owned.output);
      match best.get(&key) {
        Some(current) if current.output.commitment().amount >= owned.output.commitment().amount => {
        }
        _ => {
          best.insert(key, owned);
        }
      }
    }
    best.into_values().collect()
  }

  fn reserved_keys(&self) -> BTreeSet<[u8; 32]> {
    self
      .tracked
      .values()
      .filter(|tracked| self.is_pending(tracked))
      .flat_map(|tracked| tracked.input_keys.iter().copied())
      .collect()
  }

  /// Spendable in the next block: at least `DEFAULT_LOCK_WINDOW` blocks deep
  /// and with any additional timelock satisfied, as `monero-wallet` decides it
  /// (`Timelocked::additional_timelock_satisfied_by`).
  fn is_unlocked(&self, owned: &Owned) -> bool {
    let Some(last) = self.recent.back() else {
      return false;
    };
    let next_block = last.number + 1;
    let deep_enough = owned
      .block
      .checked_add(DEFAULT_LOCK_WINDOW)
      .is_some_and(|unlock| unlock <= next_block);
    let timelock = owned.output.additional_timelock();
    deep_enough
      && (timelock <= Timelock::Block(next_block) || timelock <= Timelock::Time(last.timestamp))
  }
}

async fn on_chain<R: ProvidesBlockchain>(
  rpc: &R,
  block: &ScannedBlock,
  tip: usize,
) -> Result<bool, WalletError> {
  if block.number > tip {
    return Ok(false);
  }
  Ok(rpc.block_hash(block.number).await.map_err(interface)? == block.hash)
}

/// `RingCT` outputs in a block, counted as `monero-wallet`'s scanner counts
/// them: the outputs of every version-2 transaction, miner transaction first.
fn ringct_outputs(block: &ScannableBlock) -> Result<u64, WalletError> {
  let mut count: u64 = 0;
  let miner = block.block.miner_transaction();
  let mut add = |outputs: usize| -> Result<(), WalletError> {
    count = u64::try_from(outputs)
      .ok()
      .and_then(|outputs| count.checked_add(outputs))
      .ok_or(WalletError::InvalidNode("output count overflow"))?;
    Ok(())
  };
  if matches!(miner, Transaction::V2 { .. }) {
    add(miner.prefix().outputs.len())?;
  }
  for transaction in &block.transactions {
    if matches!(transaction, Transaction::V2 { .. }) {
      add(transaction.prefix().outputs.len())?;
    }
  }
  Ok(count)
}

fn key_of(output: &WalletOutput) -> [u8; 32] {
  output.key().compress().to_bytes()
}

#[allow(clippy::needless_pass_by_value)] // Used with `map_err`.
fn interface(error: impl ToString) -> WalletError {
  WalletError::Interface(error.to_string())
}

fn put_u64(bytes: &mut Vec<u8>, value: usize) {
  bytes.extend_from_slice(&u64::try_from(value).unwrap_or(u64::MAX).to_le_bytes());
}

fn put_bytes(bytes: &mut Vec<u8>, field: &[u8]) {
  put_u64(bytes, field.len());
  bytes.extend_from_slice(field);
}

fn put_option(bytes: &mut Vec<u8>, value: Option<u64>) {
  match value {
    Some(value) => {
      bytes.push(1);
      bytes.extend_from_slice(&value.to_le_bytes());
    }
    None => bytes.push(0),
  }
}

fn put_spend(bytes: &mut Vec<u8>, spend: Option<Spend>) {
  match spend {
    Some(spend) => {
      bytes.push(1);
      bytes.extend_from_slice(&spend.transaction);
      put_u64(bytes, spend.block);
    }
    None => bytes.push(0),
  }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
  fn take(&mut self, length: usize) -> Result<&'a [u8], WalletError> {
    if self.0.len() < length {
      return Err(WalletError::Malformed);
    }
    let (taken, rest) = self.0.split_at(length);
    self.0 = rest;
    Ok(taken)
  }

  fn array<const N: usize>(&mut self) -> Result<[u8; N], WalletError> {
    self.take(N)?.try_into().map_err(|_| WalletError::Malformed)
  }

  fn usize(&mut self) -> Result<usize, WalletError> {
    usize::try_from(u64::from_le_bytes(self.array()?)).map_err(|_| WalletError::Malformed)
  }

  /// A count that cannot exceed `max` nor the bytes left (each entry takes at
  /// least one byte), so a hostile count cannot force a huge allocation.
  fn count(&mut self, max: usize) -> Result<usize, WalletError> {
    let count = self.usize()?;
    if count > max || count > self.0.len() {
      return Err(WalletError::Malformed);
    }
    Ok(count)
  }

  fn bytes(&mut self) -> Result<&'a [u8], WalletError> {
    let length = self.usize()?;
    self.take(length)
  }

  fn option(&mut self) -> Result<Option<u64>, WalletError> {
    match self.array::<1>()?[0] {
      0 => Ok(None),
      1 => Ok(Some(u64::from_le_bytes(self.array()?))),
      _ => Err(WalletError::Malformed),
    }
  }

  fn spend(&mut self) -> Result<Option<Spend>, WalletError> {
    match self.array::<1>()?[0] {
      0 => Ok(None),
      1 => Ok(Some(Spend {
        transaction: self.array()?,
        block: self.usize()?,
      })),
      _ => Err(WalletError::Malformed),
    }
  }
}
