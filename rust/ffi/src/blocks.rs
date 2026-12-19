//! Blocks for the wallet's sync, fetched in batches even from nodes whose
//! pruned `get_blocks.bin` omits the prunable hashes.
//!
//! `monero-daemon-rpc` fetches blocks with one `get_blocks.bin` per batch,
//! but only while the node includes each transaction's prunable hash. Many
//! nodes leave it out (monero-project/monero#10120); the library then fetches
//! every block on its own, with three requests per block. Against a public
//! node that is seconds per block: a day of blocks takes many minutes.
//!
//! [`BlockSource`] keeps the batch: when a pruned batch lacks the hashes, it
//! asks for the same blocks with their transactions in full and computes each
//! prunable hash itself, from the transaction. Nothing is trusted more than
//! before: `ProvidesScannableBlocks` still checks every block and every
//! transaction against the block's own list of transaction hashes, and a hash
//! computed here from a transaction that was tampered with does not match it.
//! Every other request goes to [`MoneroDaemon`] unchanged.

use std::{
  future::Future,
  ops::RangeInclusive,
  sync::atomic::{AtomicBool, Ordering},
};

use monero_daemon_rpc::{HttpTransport, MoneroDaemon};
use monero_epee::{Epee, EpeeError, Type, HEADER, VERSION};
use monero_interface::{
  InterfaceError, ProvidesBlockchainMeta, ProvidesUnvalidatedBlockchain,
  ProvidesUnvalidatedScannableBlocks, ProvidesUnvalidatedTransactions,
  PrunedTransactionWithPrunableHash, TransactionsError, UnvalidatedScannableBlock,
};
use monero_oxide::{
  block::Block,
  transaction::{NotPruned, Pruned, Transaction},
};

/// The most a node may send for one batch, as `monero-daemon-rpc` allows.
const MAX_RESPONSE_SIZE: usize = 100 * 1024 * 1024;

/// Set once a node sent a pruned batch without prunable hashes: later syncs
/// in this session ask for full transactions straight away instead of
/// downloading a pruned batch first only to drop it.
static PRUNED_HASHES_MISSING: AtomicBool = AtomicBool::new(false);

/// A node for the wallet's sync: [`MoneroDaemon`], with batched blocks that
/// survive nodes omitting prunable hashes.
pub(crate) struct BlockSource<T: HttpTransport> {
  daemon: MoneroDaemon<T>,
  transport: T,
}

impl<T: HttpTransport> BlockSource<T> {
  pub(crate) fn new(daemon: MoneroDaemon<T>, transport: T) -> Self {
    BlockSource { daemon, transport }
  }

  async fn get_blocks_bin(
    &self,
    start: u64,
    count: u64,
    prune: bool,
  ) -> Result<Vec<u8>, InterfaceError> {
    let mut request = Vec::with_capacity(80);
    request.extend(HEADER);
    request.push(VERSION);
    // Three fields.
    request.push(3 << 2);
    for (key, kind, value) in [
      ("prune", Type::Bool, vec![u8::from(prune)]),
      ("start_height", Type::Uint64, start.to_le_bytes().to_vec()),
      // Monero 0.18.4.3 and later stop after this many; older nodes send what
      // fits, and the extra blocks are ignored.
      (
        "max_block_count",
        Type::Uint64,
        count.to_le_bytes().to_vec(),
      ),
    ] {
      request.push(u8::try_from(key.len()).expect("short key"));
      request.extend(key.as_bytes());
      #[expect(clippy::as_conversions)]
      request.push(kind as u8);
      request.extend(value);
    }
    self
      .transport
      .post("get_blocks.bin", request, Some(MAX_RESPONSE_SIZE))
      .await
  }

  /// Blocks `range` (which must not start at 0) in as few requests as the
  /// node allows.
  async fn fetch(
    &self,
    range: RangeInclusive<usize>,
  ) -> Result<Vec<UnvalidatedScannableBlock>, InterfaceError> {
    let internal = |message: &str| InterfaceError::InternalError(message.to_owned());
    let mut start = u64::try_from(*range.start()).map_err(|_| internal("start out of range"))?;
    let end = u64::try_from(*range.end()).map_err(|_| internal("end out of range"))?;
    if start == 0 || end < start {
      return Err(internal("invalid block range"));
    }
    let mut remaining = end - start + 1;
    let mut res = Vec::with_capacity(usize::try_from(remaining).unwrap_or(0));
    while remaining > 0 {
      let pruned = !PRUNED_HASHES_MISSING.load(Ordering::Relaxed);
      let parsed = match self.get_blocks_bin(start, remaining, pruned).await {
        Ok(response) => parse_blocks(&response, pruned),
        Err(error) => Err(error),
      };
      let blocks = match parsed {
        Ok(Some(blocks)) => blocks,
        // The node left the prunable hashes out: ask again in full.
        Ok(None) => {
          PRUNED_HASHES_MISSING.store(true, Ordering::Relaxed);
          continue;
        }
        // Full transactions refused, or not those the blocks list (a pruned
        // node keeps only recent ones in full): the rest of the range the
        // library's own way, block by block. Slower, never wrong.
        Err(_) if !pruned => {
          let rest =
            usize::try_from(start).map_err(|_| internal("start out of range"))?..=*range.end();
          res.extend(
            <MoneroDaemon<T> as ProvidesUnvalidatedScannableBlocks>::contiguous_scannable_blocks(
              &self.daemon,
              rest,
            )
            .await?,
          );
          return Ok(res);
        }
        Err(error) => return Err(error),
      };
      if blocks.is_empty() {
        return Err(InterfaceError::InvalidInterface(
          "received zero blocks when requesting multiple".to_owned(),
        ));
      }
      for block in blocks {
        if remaining == 0 {
          break;
        }
        res.push(block);
        remaining -= 1;
        start += 1;
      }
    }
    Ok(res)
  }
}

fn epee_error(error: EpeeError) -> InterfaceError {
  InterfaceError::InvalidInterface(format!("EpeeError::{error:?}"))
}

fn invalid(message: &str) -> InterfaceError {
  InterfaceError::InvalidInterface(message.to_owned())
}

/// The blocks of a `get_blocks.bin` response. `None` when `pruned` and the
/// node omitted a prunable hash that the transaction needs.
///
/// Follows `monero-daemon-rpc` 0.2.0's own parser (`bin_rpc/epee.rs`), adding
/// full transactions, whose prunable hash is computed here.
fn parse_blocks(
  response: &[u8],
  pruned: bool,
) -> Result<Option<Vec<UnvalidatedScannableBlock>>, InterfaceError> {
  let mut epee = Epee::new(response).map_err(epee_error)?;
  let mut fields = epee
    .entry()
    .map_err(epee_error)?
    .fields()
    .map_err(epee_error)?;

  let mut status_ok = false;
  let mut blocks = vec![];
  let mut all_output_indexes = vec![];
  while let Some(field) = fields.next() {
    let (key, value) = field.map_err(epee_error)?;
    match key.consume() {
      b"status" => status_ok = value.to_str().map_err(epee_error)?.consume() == b"OK",
      b"blocks" => {
        let mut entries = value.iterate().map_err(epee_error)?;
        while let Some(entry) = entries.next() {
          let mut entry_fields = entry.map_err(epee_error)?.fields().map_err(epee_error)?;
          let mut block = None;
          let mut transactions = vec![];
          // Full transactions only: their hashes, to compare with the block.
          let mut hashes = vec![];
          while let Some(field) = entry_fields.next() {
            let (key, value) = field.map_err(epee_error)?;
            match key.consume() {
              b"block" => {
                let mut encoding = value.to_str().map_err(epee_error)?.consume();
                block = Some(Block::read(&mut encoding).map_err(|e| {
                  InterfaceError::InvalidInterface(format!("invalid block: {e:?}"))
                })?);
                if !encoding.is_empty() {
                  return Err(invalid("block had extraneous bytes after it"));
                }
              }
              b"txs" => {
                let mut entries = value.iterate().map_err(epee_error)?;
                while let Some(entry) = entries.next() {
                  let entry = entry.map_err(epee_error)?;
                  let mut blob = None;
                  let mut prunable_hash = None;
                  // Without pruning, monerod sends each transaction as its
                  // blob alone; with pruning, as `{ blob, prunable_hash }`.
                  let mut tx_fields = if matches!(entry.kind(), Type::String) {
                    blob = Some(entry.to_str().map_err(epee_error)?.consume());
                    None
                  } else {
                    Some(entry.fields().map_err(epee_error)?)
                  };
                  while let Some(field) = tx_fields.as_mut().and_then(|fields| fields.next()) {
                    let (key, value) = field.map_err(epee_error)?;
                    match key.consume() {
                      b"blob" => blob = Some(value.to_str().map_err(epee_error)?.consume()),
                      b"prunable_hash" => {
                        let hash = value.to_fixed_len_str(32).map_err(epee_error)?.consume();
                        prunable_hash = Some(
                          <[u8; 32]>::try_from(hash)
                            .map_err(|_| invalid("prunable hash of the wrong length"))?,
                        );
                      }
                      _ => {}
                    }
                  }
                  let Some(mut encoding) = blob else {
                    return Err(invalid("transaction without transaction encoding"));
                  };
                  let transaction = if pruned {
                    let transaction = Transaction::<Pruned>::read(&mut encoding).map_err(|e| {
                      InterfaceError::InvalidInterface(format!("invalid transaction: {e:?}"))
                    })?;
                    let prunable_hash =
                      prunable_hash.filter(|_| !matches!(transaction, Transaction::V1 { .. }));
                    // monero-project/monero#10120: missing or zero.
                    if matches!(
                      transaction,
                      Transaction::V2 {
                        proofs: Some(_),
                        ..
                      }
                    ) && prunable_hash.is_none_or(|hash| hash == [0; 32])
                    {
                      return Ok(None);
                    }
                    PrunedTransactionWithPrunableHash::new(transaction, prunable_hash)
                  } else {
                    let full = Transaction::<NotPruned>::read(&mut encoding).map_err(|e| {
                      InterfaceError::InvalidInterface(format!("invalid transaction: {e:?}"))
                    })?;
                    hashes.push(full.hash());
                    let prunable_hash = full.prunable_hash();
                    PrunedTransactionWithPrunableHash::new(
                      Transaction::<Pruned>::from(full),
                      prunable_hash,
                    )
                  }
                  .ok_or_else(|| invalid("non-v1 transaction missing prunable hash"))?;
                  if !encoding.is_empty() {
                    return Err(invalid("transaction had extraneous bytes after it"));
                  }
                  transactions.push(transaction);
                }
              }
              _ => {}
            }
          }
          let block = block.ok_or_else(|| invalid("block entry itself was missing the block"))?;
          if !pruned && hashes != block.transactions {
            return Err(invalid("full transactions do not match the block"));
          }
          blocks.push((block, transactions));
        }
      }
      b"output_indices" => {
        let mut per_block = value.iterate().map_err(epee_error)?;
        while let Some(block) = per_block.next() {
          let mut fields = block.map_err(epee_error)?.fields().map_err(epee_error)?;
          while let Some(field) = fields.next() {
            let (key, value) = field.map_err(epee_error)?;
            if key.consume() != b"indices" {
              continue;
            }
            let mut per_transaction = value.iterate().map_err(epee_error)?;
            while let Some(transaction) = per_transaction.next() {
              let mut fields = transaction
                .map_err(epee_error)?
                .fields()
                .map_err(epee_error)?;
              while let Some(field) = fields.next() {
                let (key, value) = field.map_err(epee_error)?;
                if key.consume() != b"indices" {
                  continue;
                }
                let mut indexes = value.iterate().map_err(epee_error)?;
                while let Some(index) = indexes.next() {
                  all_output_indexes.push(index.map_err(epee_error)?.to_u64().map_err(epee_error)?);
                }
              }
            }
          }
        }
      }
      _ => {}
    }
  }
  if !status_ok {
    return Err(invalid("`get_blocks.bin` did not report success"));
  }

  // The first RingCT output index of each block, from the flat list of every
  // output's index.
  let mut indexes = all_output_indexes.as_slice();
  let mut take = |first_ringct: &mut Option<u64>, transaction: &Transaction<Pruned>| {
    let outputs = transaction.prefix().outputs.len();
    if indexes.len() < outputs {
      return Err(invalid(
        "block entry omitted output indexes for present transactions",
      ));
    }
    if !matches!(transaction, Transaction::V1 { .. }) && outputs != 0 {
      *first_ringct = first_ringct.or(Some(indexes[0]));
    }
    indexes = &indexes[outputs..];
    Ok(())
  };
  let mut result = Vec::with_capacity(blocks.len());
  for (block, transactions) in blocks {
    let mut first_ringct = None;
    take(&mut first_ringct, &block.miner_transaction().clone().into())?;
    for transaction in &transactions {
      take(&mut first_ringct, transaction.as_ref())?;
    }
    result.push(UnvalidatedScannableBlock {
      block,
      transactions,
      output_index_for_first_ringct_output: first_ringct,
    });
  }
  if !indexes.is_empty() {
    return Err(invalid(
      "`get_blocks.bin` had a distinct amount of output indexes than transaction outputs",
    ));
  }
  Ok(Some(result))
}

impl<T: HttpTransport> ProvidesBlockchainMeta for BlockSource<T> {
  fn latest_block_number(&self) -> impl Send + Future<Output = Result<usize, InterfaceError>> {
    <MoneroDaemon<T> as ProvidesBlockchainMeta>::latest_block_number(&self.daemon)
  }
}

impl<T: HttpTransport> ProvidesUnvalidatedBlockchain for BlockSource<T> {
  fn contiguous_blocks(
    &self,
    range: RangeInclusive<usize>,
  ) -> impl Send + Future<Output = Result<Vec<Block>, InterfaceError>> {
    <MoneroDaemon<T> as ProvidesUnvalidatedBlockchain>::contiguous_blocks(&self.daemon, range)
  }

  fn block(&self, hash: [u8; 32]) -> impl Send + Future<Output = Result<Block, InterfaceError>> {
    <MoneroDaemon<T> as ProvidesUnvalidatedBlockchain>::block(&self.daemon, hash)
  }

  fn block_by_number(
    &self,
    number: usize,
  ) -> impl Send + Future<Output = Result<Block, InterfaceError>> {
    <MoneroDaemon<T> as ProvidesUnvalidatedBlockchain>::block_by_number(&self.daemon, number)
  }

  fn block_hash(
    &self,
    number: usize,
  ) -> impl Send + Future<Output = Result<[u8; 32], InterfaceError>> {
    <MoneroDaemon<T> as ProvidesUnvalidatedBlockchain>::block_hash(&self.daemon, number)
  }
}

impl<T: HttpTransport> ProvidesUnvalidatedTransactions for BlockSource<T> {
  fn transactions(
    &self,
    hashes: &[[u8; 32]],
  ) -> impl Send + Future<Output = Result<Vec<Transaction>, TransactionsError>> {
    <MoneroDaemon<T> as ProvidesUnvalidatedTransactions>::transactions(&self.daemon, hashes)
  }

  fn pruned_transactions(
    &self,
    hashes: &[[u8; 32]],
  ) -> impl Send + Future<Output = Result<Vec<PrunedTransactionWithPrunableHash>, TransactionsError>>
  {
    <MoneroDaemon<T> as ProvidesUnvalidatedTransactions>::pruned_transactions(&self.daemon, hashes)
  }
}

impl<T: HttpTransport> ProvidesUnvalidatedScannableBlocks for BlockSource<T> {
  fn contiguous_scannable_blocks(
    &self,
    range: RangeInclusive<usize>,
  ) -> impl Send + Future<Output = Result<Vec<UnvalidatedScannableBlock>, InterfaceError>> {
    async move {
      // The genesis block cannot be asked for this way (monerod ignores a
      // start height of 0); it never needs scanning by a group anyway.
      if *range.start() == 0 {
        return <MoneroDaemon<T> as ProvidesUnvalidatedScannableBlocks>::contiguous_scannable_blocks(
          &self.daemon,
          range,
        )
        .await;
      }
      self.fetch(range).await
    }
  }

  fn scannable_block(
    &self,
    hash: [u8; 32],
  ) -> impl Send + Future<Output = Result<UnvalidatedScannableBlock, InterfaceError>> {
    <MoneroDaemon<T> as ProvidesUnvalidatedScannableBlocks>::scannable_block(&self.daemon, hash)
  }

  fn scannable_block_by_number(
    &self,
    number: usize,
  ) -> impl Send + Future<Output = Result<UnvalidatedScannableBlock, InterfaceError>> {
    async move {
      let mut blocks = self.contiguous_scannable_blocks(number..=number).await?;
      match (blocks.pop(), blocks.is_empty()) {
        (Some(block), true) => Ok(block),
        _ => Err(InterfaceError::InternalError(
          "expected exactly one block".to_owned(),
        )),
      }
    }
  }
}
