//! The RingCT output distribution for decoy selection, kept between
//! payments.
//!
//! Choosing decoys needs the cumulative count of RingCT outputs at every
//! block since RingCT began: on stagenet about 18 MB, which
//! `monero-daemon-rpc` downloads again for every input of every payment.
//! [`DecoySource`] downloads it once per network, then only the blocks
//! since, starting [`REFETCH`] blocks back. The first refetched entry must
//! equal the one kept: otherwise the chain changed deeper than that (or the
//! node serves another chain) and the whole distribution is downloaded
//! again. Older entries of a cumulative distribution never change.
//!
//! It is kept on disk too (public chain data, nothing about the user) with
//! the hash of its last block, which must match the node's before the file
//! is used: only the first payment after installing waits for the whole
//! distribution, as wallets keep it between sessions.
//!
//! The distribution only shapes which outputs are picked as decoys; the
//! outputs themselves are still fetched and checked by `monero-wallet` for
//! every payment. Everything stored is checked to increase monotonically and
//! to have the length its range implies.

use std::{
  fs,
  future::Future,
  io::Write as _,
  ops::{Bound, RangeBounds},
  path::PathBuf,
  sync::{
    atomic::{AtomicU64, Ordering},
    Mutex, PoisonError,
  },
};

use monero_daemon_rpc::{HttpTransport, MoneroDaemon};
use monero_interface::{
  EvaluateUnlocked, InterfaceError, ProvidesBlockchainMeta, ProvidesUnvalidatedBlockchain,
  ProvidesUnvalidatedDecoys, TransactionsError,
};
use monero_oxide::ed25519::Point;

/// Blocks fetched again at the tip on every refresh.
const REFETCH: usize = 20;

/// New blocks needed before the file is written again (about a day).
const SAVE_EVERY: usize = 720;

const MAGIC: &[u8; 4] = b"CMD2";

/// Per network: the block the distribution starts at and the cumulative
/// counts from there.
#[derive(Clone)]
struct Cached {
  network: u8,
  start: usize,
  distribution: Vec<u64>,
  /// Length last written to disk.
  saved: usize,
  /// Loaded from disk and not yet compared with the node's chain.
  unverified_hash: Option<[u8; 32]>,
}

impl Cached {
  fn end(&self) -> Option<usize> {
    self
      .start
      .checked_add(self.distribution.len())?
      .checked_sub(1)
  }
}

static CACHE: Mutex<Vec<Cached>> = Mutex::new(Vec::new());
static DIRECTORY: Mutex<Option<PathBuf>> = Mutex::new(None);
static WRITES: AtomicU64 = AtomicU64::new(0);

fn with_cache<R>(f: impl FnOnce(&mut Vec<Cached>) -> R) -> R {
  f(&mut CACHE.lock().unwrap_or_else(PoisonError::into_inner))
}

/// Where the distribution is kept between sessions.
pub(crate) fn set_directory(directory: PathBuf) {
  *DIRECTORY.lock().unwrap_or_else(PoisonError::into_inner) = Some(directory);
}

fn file(network: u8) -> Option<PathBuf> {
  DIRECTORY
    .lock()
    .unwrap_or_else(PoisonError::into_inner)
    .as_ref()
    .map(|directory| directory.join(format!("ringct-distribution-{network}.bin")))
}

fn monotonic(distribution: &[u64]) -> bool {
  distribution.windows(2).all(|pair| pair[0] <= pair[1])
}

/// The magic, `start`, the hash of the last block, the count, then each
/// entry as the varint of its increase over the previous one (a few MB
/// instead of 8 bytes per block). `distribution` must be monotonic.
fn encode(start: usize, end_hash: [u8; 32], distribution: &[u64]) -> Vec<u8> {
  let mut out = Vec::with_capacity(52 + distribution.len() * 2);
  out.extend(MAGIC);
  out.extend(u64::try_from(start).unwrap_or(u64::MAX).to_le_bytes());
  out.extend(end_hash);
  out.extend(
    u64::try_from(distribution.len())
      .unwrap_or(u64::MAX)
      .to_le_bytes(),
  );
  let mut previous = 0u64;
  for value in distribution {
    let mut delta = value.saturating_sub(previous);
    previous = *value;
    loop {
      let low = u8::try_from(delta & 0x7f).expect("seven bits");
      delta >>= 7;
      if delta == 0 {
        out.push(low);
        break;
      }
      out.push(low | 0x80);
    }
  }
  out
}

fn decode(bytes: &[u8]) -> Option<(usize, [u8; 32], Vec<u64>)> {
  let rest = bytes.strip_prefix(MAGIC.as_slice())?;
  let start = usize::try_from(u64::from_le_bytes(rest.get(..8)?.try_into().ok()?)).ok()?;
  let end_hash: [u8; 32] = rest.get(8..40)?.try_into().ok()?;
  let count = usize::try_from(u64::from_le_bytes(rest.get(40..48)?.try_into().ok()?)).ok()?;
  let mut data = rest.get(48..)?;
  // At least a byte per entry: a larger count is a damaged file.
  if count == 0 || count > data.len() {
    return None;
  }
  start.checked_add(count)?;
  let mut distribution = Vec::with_capacity(count);
  let mut previous = 0u64;
  for _ in 0..count {
    let mut delta = 0u64;
    let mut shift = 0u32;
    loop {
      let (&byte, tail) = data.split_first()?;
      data = tail;
      if shift > 63 {
        return None;
      }
      delta |= u64::from(byte & 0x7f).checked_shl(shift)?;
      shift += 7;
      if byte & 0x80 == 0 {
        break;
      }
    }
    previous = previous.checked_add(delta)?;
    distribution.push(previous);
  }
  data.is_empty().then_some((start, end_hash, distribution))
}

fn load(network: u8) -> Option<Cached> {
  let (start, end_hash, distribution) = decode(&fs::read(file(network)?).ok()?)?;
  Some(Cached {
    network,
    start,
    saved: distribution.len(),
    distribution,
    unverified_hash: Some(end_hash),
  })
}

fn forget(network: u8) {
  with_cache(|cache| cache.retain(|entry| entry.network != network));
  if let Some(path) = file(network) {
    let _ = fs::remove_file(path);
  }
}

/// Written through a temporary file of its own and a rename, so a crash
/// never leaves a half-written file and two saves never mix. A failure only
/// means the next session downloads again.
fn save(network: u8, start: usize, end_hash: [u8; 32], distribution: &[u64]) {
  let Some(path) = file(network) else { return };
  let temporary = path.with_extension(format!(
    "{}-{}.tmp",
    std::process::id(),
    WRITES.fetch_add(1, Ordering::Relaxed)
  ));
  let written = (|| {
    if let Some(parent) = path.parent() {
      fs::create_dir_all(parent)?;
    }
    let mut out = fs::File::create(&temporary)?;
    out.write_all(&encode(start, end_hash, distribution))?;
    out.sync_all()?;
    fs::rename(&temporary, &path)
  })();
  if written.is_err() {
    let _ = fs::remove_file(&temporary);
  }
}

/// A node for decoy selection, with the distribution cached per network
/// (`network` is any stable tag for it).
pub(crate) struct DecoySource<'a, T: HttpTransport> {
  daemon: &'a MoneroDaemon<T>,
  network: u8,
}

impl<'a, T: HttpTransport> DecoySource<'a, T> {
  pub(crate) fn new(daemon: &'a MoneroDaemon<T>, network: u8) -> Self {
    DecoySource { daemon, network }
  }

  async fn block_hash(&self, number: usize) -> Result<[u8; 32], InterfaceError> {
    <MoneroDaemon<T> as ProvidesUnvalidatedBlockchain>::block_hash(self.daemon, number).await
  }

  async fn fetch(&self, from: usize, to: usize) -> Result<Vec<u64>, InterfaceError> {
    <MoneroDaemon<T> as ProvidesUnvalidatedDecoys>::ringct_output_distribution(
      self.daemon,
      from..=to,
    )
    .await
  }

  /// The kept entry, if any: loaded from disk the first time, and used from
  /// disk only once its last block is the node's.
  async fn cached(&self) -> Result<Option<Cached>, InterfaceError> {
    let entry = with_cache(|cache| {
      if !cache.iter().any(|entry| entry.network == self.network) {
        if let Some(entry) = load(self.network) {
          cache.push(entry);
        }
      }
      cache
        .iter()
        .find(|entry| entry.network == self.network)
        .cloned()
    });
    let Some(mut entry) = entry else {
      return Ok(None);
    };
    if let (Some(expected), Some(end)) = (entry.unverified_hash, entry.end()) {
      if self.block_hash(end).await.ok() != Some(expected) {
        // Another chain, or one that changed under the file: not used.
        forget(self.network);
        return Ok(None);
      }
      entry.unverified_hash = None;
      with_cache(|cache| {
        if let Some(kept) = cache.iter_mut().find(|kept| kept.network == self.network) {
          kept.unverified_hash = None;
        }
      });
    }
    Ok(Some(entry))
  }

  /// The distribution from RingCT's start to `to`, from the cache where it
  /// can.
  async fn distribution_to(&self, to: usize) -> Result<Vec<u64>, InterfaceError> {
    if let Some(entry) = self.cached().await? {
      if let Some(distribution) = self.extend(entry, to).await? {
        return Ok(distribution);
      }
      // The kept part does not join the node's: start over.
      forget(self.network);
    }
    self.download(to).await
  }

  /// The kept entry brought to `to`. `None` when the refetched part does not
  /// join it exactly.
  async fn extend(&self, entry: Cached, to: usize) -> Result<Option<Vec<u64>>, InterfaceError> {
    let Some(end) = entry.end() else {
      return Ok(None);
    };
    if to < entry.start {
      return Ok(Some(vec![]));
    }
    if to.saturating_add(REFETCH) <= end {
      // Old enough to be settled: straight from the cache.
      let length = to - entry.start + 1;
      return Ok(Some(entry.distribution[..length].to_vec()));
    }
    // The new blocks, and the last few again, starting at a kept entry.
    let from = end.saturating_sub(REFETCH).max(entry.start);
    let fresh = self.fetch(from, to).await?;
    let keep = from - entry.start;
    let joins = to.checked_sub(from).and_then(|span| span.checked_add(1)) == Some(fresh.len())
      && fresh.first() == entry.distribution.get(keep)
      && monotonic(&fresh);
    if !joins {
      return Ok(None);
    }
    let mut distribution = entry.distribution;
    distribution.truncate(keep);
    distribution.extend(&fresh);
    let save_now = distribution.len() >= entry.saved.saturating_add(SAVE_EVERY);
    let end_hash = if save_now {
      Some(self.block_hash(to).await?)
    } else {
      None
    };
    with_cache(|cache| {
      if let Some(kept) = cache.iter_mut().find(|kept| kept.network == self.network) {
        kept.distribution.clone_from(&distribution);
        if save_now {
          kept.saved = distribution.len();
        }
      }
    });
    if let Some(end_hash) = end_hash {
      save(self.network, entry.start, end_hash, &distribution);
    }
    Ok(Some(distribution))
  }

  /// The whole distribution, checked, then kept in memory and on disk.
  async fn download(&self, to: usize) -> Result<Vec<u64>, InterfaceError> {
    let distribution = self.fetch(0, to).await?;
    if distribution.is_empty() {
      return Ok(distribution);
    }
    let Some(start) = to
      .checked_add(1)
      .and_then(|after| after.checked_sub(distribution.len()))
    else {
      return Err(InterfaceError::InvalidInterface(
        "the distribution is longer than the chain".to_owned(),
      ));
    };
    if !monotonic(&distribution) {
      return Err(InterfaceError::InvalidInterface(
        "received output distribution didn't increase monotonically".to_owned(),
      ));
    }
    let end_hash = self.block_hash(to).await?;
    save(self.network, start, end_hash, &distribution);
    with_cache(|cache| {
      cache.retain(|entry| entry.network != self.network);
      cache.push(Cached {
        network: self.network,
        start,
        saved: distribution.len(),
        distribution: distribution.clone(),
        unverified_hash: None,
      });
    });
    Ok(distribution)
  }

  /// Fills the cache up to the node's tip, ahead of a payment.
  pub(crate) async fn warm(&self) -> Result<(), InterfaceError> {
    let tip = self.latest_block_number().await?;
    self.distribution_to(tip).await.map(|_| ())
  }
}

impl<T: HttpTransport> ProvidesBlockchainMeta for DecoySource<'_, T> {
  fn latest_block_number(&self) -> impl Send + Future<Output = Result<usize, InterfaceError>> {
    <MoneroDaemon<T> as ProvidesBlockchainMeta>::latest_block_number(self.daemon)
  }
}

impl<T: HttpTransport> ProvidesUnvalidatedDecoys for DecoySource<'_, T> {
  fn ringct_output_distribution(
    &self,
    range: impl Send + RangeBounds<usize>,
  ) -> impl Send + Future<Output = Result<Vec<u64>, InterfaceError>> {
    let from = match range.start_bound() {
      Bound::Included(from) => Some(*from),
      Bound::Excluded(from) => from.checked_add(1),
      Bound::Unbounded => Some(0),
    };
    let to = match range.end_bound() {
      Bound::Included(to) => Some(Some(*to)),
      Bound::Excluded(to) => Some(to.checked_sub(1)),
      Bound::Unbounded => None,
    };
    async move {
      let to = match to {
        Some(Some(to)) => to,
        Some(None) => {
          return Err(InterfaceError::InternalError(
            "range's to wasn't representable".to_owned(),
          ))
        }
        None => self.latest_block_number().await?,
      };
      match from {
        // Decoy selection always asks from the start: that is what is cached.
        Some(0) => self.distribution_to(to).await,
        Some(from) => self.fetch(from, to).await,
        None => Err(InterfaceError::InternalError(
          "range's from wasn't representable".to_owned(),
        )),
      }
    }
  }

  fn unlocked_ringct_outputs(
    &self,
    indexes: &[u64],
    evaluate_unlocked: EvaluateUnlocked,
  ) -> impl Send + Future<Output = Result<Vec<Option<[Point; 2]>>, TransactionsError>> {
    <MoneroDaemon<T> as ProvidesUnvalidatedDecoys>::unlocked_ringct_outputs(
      self.daemon,
      indexes,
      evaluate_unlocked,
    )
  }
}

#[cfg(test)]
mod tests {
  use super::{decode, encode, monotonic};

  #[test]
  fn distribution_round_trips() {
    let distribution = vec![0, 0, 3, 3, 130, 131, 20_000, 1 << 40];
    let hash = [7; 32];
    assert_eq!(
      decode(&encode(1_220_516, hash, &distribution)),
      Some((1_220_516, hash, distribution))
    );
  }

  #[test]
  fn damaged_files_are_refused() {
    let bytes = encode(5, [1; 32], &[1, 2, 300]);
    assert_eq!(decode(&bytes[..bytes.len() - 1]), None);
    let mut longer = bytes.clone();
    longer.push(0);
    assert_eq!(decode(&longer), None);
    assert_eq!(decode(b"XXXX"), None);
    // The earlier format, without the block hash, is not read.
    assert_eq!(decode(b"CMD1\0\0\0\0\0\0\0\0"), None);
  }

  #[test]
  fn monotonic_is_checked() {
    assert!(monotonic(&[1, 1, 2, 9]));
    assert!(!monotonic(&[1, 3, 2]));
  }
}
