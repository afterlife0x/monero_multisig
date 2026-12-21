//! Real Monero transactions, signed by members of a group created with our
//! ceremony, accepted by the official `monerod` and found by their recipients.
//!
//! Run python3 tool/regtest.py at the SDK root. It starts a fresh offline
//! daemon, selects a loopback port and removes its temporary chain afterwards.
//!
//! The tests take a lock on the node so that their mining cannot interleave.

mod common;

use std::{
  collections::BTreeMap,
  io::{Read as _, Write as _},
  net::TcpStream,
  sync::{Mutex, PoisonError},
};

use rand_core::{OsRng, RngCore as _};
use zeroize::Zeroizing;

use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use monero_simple_request_rpc::{prelude::MoneroDaemon, SimpleRequestTransport};
use monero_wallet::{
  address::{MoneroAddress, Network},
  ed25519::{Point, Scalar},
  interface::{prelude::*, FeePriority},
  ringct::RctType,
  send::{Change, SignableTransaction},
  transaction::Transaction,
  OutputWithDecoys, Scanner, ViewPair, WalletOutput, DEFAULT_LOCK_WINDOW,
};

use monero_multisig_core::{
  ceremony::GroupKeys,
  envelope::{open, seal, MessageKind},
  signing::{approve, summarize, view_pair, Proposal, SigningError},
  wallet::{GroupWallet, SpendRecord, WalletError},
};

use common::*;

fn port() -> u16 {
  std::env::var("MONEROD_REGTEST_PORT")
    .ok()
    .and_then(|value| value.parse::<u16>().ok())
    .filter(|value| *value != 0)
    .expect("use tool/regtest.py with a fresh local daemon")
}

const RING_SIZE: u8 = 16;
const MIN_CHAIN: usize = 1_500;

type Rpc = MoneroDaemon<SimpleRequestTransport>;

/// One node, one test at a time.
static NODE_LOCK: Mutex<()> = Mutex::new(());

/// A single-signer wallet: its spend key, view pair and address.
fn random_spender() -> (Zeroizing<Scalar>, ViewPair, MoneroAddress) {
  let spend: curve25519_dalek::Scalar = Scalar::random(&mut OsRng).into();
  let view: curve25519_dalek::Scalar = Scalar::random(&mut OsRng).into();
  let pair = ViewPair::new(
    Point::from(&spend * ED25519_BASEPOINT_TABLE),
    Zeroizing::new(Scalar::from(view)),
  )
  .unwrap();
  let address = pair.legacy_address(Network::Mainnet);
  (Zeroizing::new(Scalar::from(spend)), pair, address)
}

fn random_wallet() -> (ViewPair, MoneroAddress) {
  let (_, pair, address) = random_spender();
  (pair, address)
}

/// Every output of `view` in the blocks of `range`, scanned directly with
/// `monero-wallet`: the reference the wallet state is compared with.
async fn scan_range(
  rpc: &Rpc,
  view: &ViewPair,
  range: std::ops::RangeInclusive<usize>,
) -> Vec<WalletOutput> {
  let mut scanner = Scanner::new(view.clone());
  let mut found = Vec::new();
  for number in range {
    let block = rpc.scannable_block_by_number(number).await.unwrap();
    found.extend(scanner.scan(block).unwrap().ignore_additional_timelock());
  }
  found
}

/// `monerod`'s `/pop_blocks`, which removes the newest blocks from the chain.
/// It is not part of monero-oxide's interface, so it is sent as raw HTTP.
fn pop_blocks(count: usize) {
  let body = format!("{{\"nblocks\":{count}}}");
  let mut stream = TcpStream::connect(("127.0.0.1", port())).unwrap();
  write!(
    stream,
    "POST /pop_blocks HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\
     Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
    body.len()
  )
  .unwrap();
  let mut response = String::new();
  stream.read_to_string(&mut response).unwrap();
  assert!(
    response.contains("\"status\": \"OK\""),
    "pop_blocks failed: {response}"
  );
}

async fn node() -> Rpc {
  let rpc = SimpleRequestTransport::new(format!("http://127.0.0.1:{}", port()))
    .await
    .expect("a disposable local monerod regtest node (see the file header)");
  // Decoy ages follow monero-wallet's gamma distribution (as wallet2), which
  // assumes 120-second blocks: the median draw is about 1,300 blocks back.
  // With at most 10 * ring size draws, a chain of a few hundred blocks, where
  // the newest miner outputs are still locked, makes selection fail often
  // ("hit decoy selection round limit"; monero-oxide raises the limit
  // 1000-fold in its own unit tests for fresh chains). With 1,500 blocks,
  // roughly 40% of draws are usable and a failure becomes negligible.
  let miner = random_wallet().1;
  while rpc.latest_block_number().await.unwrap() < MIN_CHAIN {
    rpc.generate_blocks(&miner, 100).await.unwrap();
  }
  rpc
}

/// Mines 60 blocks to `view` and returns the miner output of the first one,
/// spendable from the next block on.
async fn fund(rpc: &Rpc, view: &ViewPair) -> WalletOutput {
  let start = rpc.latest_block_number().await.unwrap() + 1;
  rpc
    .generate_blocks(&view.legacy_address(Network::Mainnet), 60)
    .await
    .unwrap();
  let block = rpc.block_by_number(start).await.unwrap();
  let mut outputs = Scanner::new(view.clone())
    .scan(rpc.expand_to_scannable_block(block).await.unwrap())
    .unwrap()
    .ignore_additional_timelock();
  assert_eq!(outputs.len(), 1, "one miner output per block");
  outputs.swap_remove(0)
}

/// Mines until `hash` is in a block, then until its outputs unlock. Returns
/// the block that contains it.
async fn confirm(rpc: &Rpc, hash: [u8; 32]) -> monero_wallet::block::Block {
  let miner = random_wallet().1;
  let mut height = rpc.latest_block_number().await.unwrap() + 1;
  let block = loop {
    let candidate = rpc.block_by_number(height - 1).await.unwrap();
    if candidate.transactions.contains(&hash) {
      break candidate;
    }
    height = rpc.generate_blocks(&miner, 1).await.unwrap().1 + 1;
  };
  for _ in 0..(DEFAULT_LOCK_WINDOW - 1) {
    rpc.generate_blocks(&miner, 1).await.unwrap();
  }
  block
}

async fn rct_type(rpc: &Rpc) -> RctType {
  let latest = rpc
    .block_by_number(rpc.latest_block_number().await.unwrap())
    .await
    .unwrap();
  match latest.header.hardfork_version {
    15 | 16 => RctType::ClsagBulletproofPlus,
    version => panic!("unexpected hard fork version {version}"),
  }
}

/// The same output (key, commitment, ring) placed at another position on
/// chain: what a burning-bug duplicate of a group output looks like to a
/// signer.
fn moved(input: &OutputWithDecoys) -> OutputWithDecoys {
  let bytes = input.serialize();
  let decoys = input.decoys();
  let head = &bytes[..bytes.len() - decoys.serialize().len()];
  let mut offsets = decoys.offsets().to_vec();
  offsets[0] += 1;
  let shifted =
    monero_clsag::Decoys::new(offsets, decoys.signer_index(), decoys.ring().to_vec()).unwrap();
  let mut out = head.to_vec();
  out.extend(shifted.serialize());
  OutputWithDecoys::read(&mut out.as_slice()).unwrap()
}

fn fresh_outgoing_view_key() -> Zeroizing<[u8; 32]> {
  let mut key = Zeroizing::new([0u8; 32]);
  OsRng.fill_bytes(key.as_mut());
  key
}

/// One envelope from `from` to `to`, opened by `to`: the payload as received.
fn deliver(
  group: &Group,
  session: [u8; 32],
  kind: MessageKind,
  from: u16,
  to: u16,
  payload: Vec<u8>,
) -> Vec<u8> {
  let sealed = seal(
    group.device(from),
    &group.roster,
    session,
    kind,
    from,
    to,
    0,
    payload,
  )
  .unwrap();
  open(group.device(to), &group.roster, to, session, &sealed)
    .unwrap()
    .payload()
    .to_vec()
}

/// Both signing rounds between two signers, every message in an envelope.
/// `corrupt_share_of` replaces that signer's share in transit.
fn sign_pair(
  group: &Group,
  keys: &[GroupKeys],
  proposal: &Proposal,
  pair: (u16, u16),
  corrupt_share_of: Option<u16>,
) -> (
  Result<Transaction, SigningError>,
  Result<Transaction, SigningError>,
) {
  let (a, b) = pair;
  let key = |index: u16| &keys[usize::from(index) - 1];
  let session = proposal.id();

  // The proposal reaches the second signer, which rebuilds it from the bytes.
  let received = Proposal::from_bytes(&deliver(
    group,
    keys[0].descriptor().context(),
    MessageKind::SigningProposal,
    a,
    b,
    proposal.to_bytes(),
  ))
  .unwrap();
  assert_eq!(&received, proposal);

  let (state_a, pre_a) = approve(key(a), proposal, &mut OsRng).unwrap();
  let (state_b, pre_b) = approve(key(b), &received, &mut OsRng).unwrap();
  let pre_a = deliver(group, session, MessageKind::SigningPreprocess, a, b, pre_a);
  let pre_b = deliver(group, session, MessageKind::SigningPreprocess, b, a, pre_b);

  let (state_a, share_a) = state_a.sign(&BTreeMap::from([(b, pre_b)])).unwrap();
  let (state_b, share_b) = state_b.sign(&BTreeMap::from([(a, pre_a)])).unwrap();
  let mut share_a = deliver(group, session, MessageKind::SigningShare, a, b, share_a);
  let mut share_b = deliver(group, session, MessageKind::SigningShare, b, a, share_b);
  if corrupt_share_of == Some(a) {
    share_a = <[u8; 32]>::from(Scalar::random(&mut OsRng)).to_vec();
  }
  if corrupt_share_of == Some(b) {
    share_b = <[u8; 32]>::from(Scalar::random(&mut OsRng)).to_vec();
  }
  (
    state_a.complete(&BTreeMap::from([(b, share_b)])),
    state_b.complete(&BTreeMap::from([(a, share_a)])),
  )
}

#[tokio::test]
#[ignore = "run tool/regtest.py with a disposable local monerod"]
#[allow(clippy::await_holding_lock)]
async fn a_group_spends_on_regtest() {
  let _node = NODE_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
  let rpc = node().await;
  let group = Group::new(2, 3);
  let keys = run_group(&group);

  // Every member derives the same wallet.
  let wallets: Vec<ViewPair> = keys.iter().map(|k| view_pair(k).unwrap()).collect();
  let address = wallets[0].legacy_address(Network::Mainnet);
  for wallet in &wallets {
    assert_eq!(wallet.legacy_address(Network::Mainnet), address);
  }
  let group_view = wallets[0].clone();

  let output = fund(&rpc, &group_view).await;
  let funded = output.commitment().amount;
  let rct_type = rct_type(&rpc).await;
  let fee_rate = rpc
    .fee_rate(FeePriority::Unimportant, u64::MAX)
    .await
    .unwrap();

  // 1. Signers 1 and 3 pay a third of the funds to a new wallet.
  let (recipient_view, recipient_address) = random_wallet();
  let amount = funded / 3;
  let input = OutputWithDecoys::new(
    &mut OsRng,
    &rpc,
    RING_SIZE,
    rpc.latest_block_number().await.unwrap(),
    output.clone(),
  )
  .await
  .unwrap();
  let proposal = Proposal::new(
    Network::Mainnet,
    rct_type,
    fresh_outgoing_view_key(),
    vec![1, 3],
    vec![input.clone()],
    vec![(recipient_address, amount)],
    vec![],
    fee_rate,
  )
  .unwrap();

  // Every member computes the same summary on its own.
  let summary = summarize(&keys[0], &proposal).unwrap();
  for member in &keys[1..] {
    assert_eq!(summarize(member, &proposal).unwrap(), summary);
  }
  assert_eq!(summary.inputs_total, funded);
  assert_eq!(summary.payments, vec![(recipient_address, amount)]);
  assert_eq!(summary.inputs_total, amount + summary.fee + summary.change);
  assert!(summary.fee > 0);

  // Refusals before any signing: a non-signer, and wrong signer sets.
  assert_eq!(
    approve(&keys[1], &proposal, &mut OsRng).unwrap_err(),
    SigningError::NotASigner
  );
  for signers in [vec![1], vec![1, 2, 3]] {
    let wrong = Proposal::new(
      Network::Mainnet,
      rct_type,
      fresh_outgoing_view_key(),
      signers,
      vec![input.clone()],
      vec![(recipient_address, amount)],
      vec![],
      fee_rate,
    )
    .unwrap();
    assert!(matches!(
      approve(&keys[0], &wrong, &mut OsRng).unwrap_err(),
      SigningError::InvalidSigners(_)
    ));
  }

  // A corrupt share is attributed to its signer and yields no transaction.
  let (one, three) = sign_pair(&group, &keys, &proposal, (1, 3), Some(3));
  assert_eq!(one.unwrap_err(), SigningError::InvalidShare { signer: 3 });
  assert!(
    three.is_ok(),
    "the honest share of signer 1 verifies at signer 3"
  );

  // The real signature, with new nonces.
  let proposal = Proposal::new(
    Network::Mainnet,
    rct_type,
    fresh_outgoing_view_key(),
    vec![1, 3],
    vec![input],
    vec![(recipient_address, amount)],
    vec![],
    fee_rate,
  )
  .unwrap();
  let summary = summarize(&keys[0], &proposal).unwrap();
  let (one, three) = sign_pair(&group, &keys, &proposal, (1, 3), None);
  let transaction = one.unwrap();
  assert_eq!(
    transaction,
    three.unwrap(),
    "both signers assemble the same transaction"
  );

  // The official node accepts it.
  rpc.publish_transaction(&transaction).await.unwrap();
  let block = confirm(&rpc, transaction.hash()).await;
  let block = rpc.expand_to_scannable_block(block).await.unwrap();
  assert_eq!(
    rpc.transaction(transaction.hash()).await.unwrap().hash(),
    transaction.hash()
  );

  // The recipient finds exactly its payment.
  let paid = Scanner::new(recipient_view)
    .scan(block.clone())
    .unwrap()
    .not_additionally_locked();
  assert_eq!(paid.len(), 1);
  assert_eq!(paid[0].commitment().amount, amount);
  assert_eq!(paid[0].transaction(), transaction.hash());

  // The group finds exactly its change.
  let change: Vec<WalletOutput> = Scanner::new(group_view.clone())
    .scan(block)
    .unwrap()
    .not_additionally_locked()
    .into_iter()
    .filter(|output| output.transaction() == transaction.hash())
    .collect();
  assert_eq!(change.len(), 1);
  assert_eq!(change[0].commitment().amount, summary.change);

  // 2. Another pair, signers 2 and 3, spends the change back to the group's
  // own address: any t members can sign, and change outputs are spendable.
  let input = OutputWithDecoys::new(
    &mut OsRng,
    &rpc,
    RING_SIZE,
    rpc.latest_block_number().await.unwrap(),
    change[0].clone(),
  )
  .await
  .unwrap();
  let to_self = summary.change / 2;
  let proposal = Proposal::new(
    Network::Mainnet,
    rct_type,
    fresh_outgoing_view_key(),
    vec![2, 3],
    vec![input],
    vec![(address, to_self)],
    vec![],
    fee_rate,
  )
  .unwrap();
  let second_summary = summarize(&keys[1], &proposal).unwrap();
  let (two, three) = sign_pair(&group, &keys, &proposal, (2, 3), None);
  let second = two.unwrap();
  assert_eq!(second, three.unwrap());
  rpc.publish_transaction(&second).await.unwrap();
  let block = confirm(&rpc, second.hash()).await;
  let block = rpc.expand_to_scannable_block(block).await.unwrap();
  let mut received: Vec<u64> = Scanner::new(group_view.clone())
    .scan(block)
    .unwrap()
    .not_additionally_locked()
    .into_iter()
    .filter(|output| output.transaction() == second.hash())
    .map(|output| output.commitment().amount)
    .collect();
  received.sort_unstable();
  let mut expected = vec![to_self, second_summary.change];
  expected.sort_unstable();
  assert_eq!(received, expected, "the payment to self and the change");

  // 3. An input that does not belong to the group is refused before any
  // nonce exists.
  let (foreign_view, _) = random_wallet();
  let foreign = fund(&rpc, &foreign_view).await;
  let foreign_input = OutputWithDecoys::new(
    &mut OsRng,
    &rpc,
    RING_SIZE,
    rpc.latest_block_number().await.unwrap(),
    foreign,
  )
  .await
  .unwrap();
  let proposal = Proposal::new(
    Network::Mainnet,
    rct_type,
    fresh_outgoing_view_key(),
    vec![1, 2],
    vec![foreign_input],
    vec![(recipient_address, 1_000_000)],
    vec![],
    fee_rate,
  )
  .unwrap();
  assert_eq!(
    approve(&keys[0], &proposal, &mut OsRng).unwrap_err(),
    SigningError::InputNotOwned
  );

  println!(
    "regtest: spent {} atomic units in {} and {} (fees {} and {})",
    funded,
    hex(transaction.hash()),
    hex(second.hash()),
    summary.fee,
    second_summary.fee
  );
}

fn hex(bytes: [u8; 32]) -> String {
  bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The wallet state, against the official node: mining income, a regular
/// payment received, a group spend seen by every member (signer or not),
/// persistence, a real chain reorganization, and data a malicious node could
/// send. After each step the state is compared with an independent scan.
#[tokio::test]
#[ignore = "run tool/regtest.py with a disposable local monerod"]
#[allow(clippy::await_holding_lock, clippy::too_many_lines)]
async fn the_wallet_follows_the_chain() {
  let _node = NODE_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
  let rpc = node().await;
  let group = Group::new(2, 3);
  let keys = run_group(&group);
  let views: Vec<ViewPair> = keys.iter().map(|k| view_pair(k).unwrap()).collect();
  let view = views[0].clone();
  let address = view.legacy_address(Network::Mainnet);
  let restore = rpc.latest_block_number().await.unwrap() + 1;
  let mut wallets: Vec<GroupWallet> = views.iter().map(|v| GroupWallet::new(v, restore)).collect();

  // A. Mining income: 60 blocks to the group.
  rpc.generate_blocks(&address, 60).await.unwrap();
  for (wallet, member_view) in wallets.iter_mut().zip(&views) {
    let report = wallet.sync(&rpc, member_view).await.unwrap();
    assert_eq!(report.scanned, 60);
    assert_eq!(report.rolled_back, 0);
  }
  let tip = rpc.latest_block_number().await.unwrap();
  let reference = scan_range(&rpc, &view, restore..=tip).await;
  assert_eq!(reference.len(), 60);
  let incoming = wallets[0].incoming();
  assert_eq!(incoming.len(), 60);
  for (entry, output) in incoming.iter().zip(&reference) {
    assert_eq!(entry.transaction, output.transaction());
    assert_eq!(entry.amount, output.commitment().amount);
  }
  let mined: u64 = reference.iter().map(|o| o.commitment().amount).sum();
  let balance = wallets[0].balance();
  assert_eq!(balance.total, mined);
  // Miner outputs stay locked for 60 blocks: only the first one is spendable.
  assert_eq!(balance.unlocked, reference[0].commitment().amount);
  assert_eq!(wallets[0].spendable().len(), 1);
  assert_eq!(wallets[0], wallets[1]);
  assert_eq!(wallets[1], wallets[2]);

  // B. A regular payment from a single-signer wallet.
  let (sender_spend, sender_view, _) = random_spender();
  let sender_output = fund(&rpc, &sender_view).await;
  let rct_type = rct_type(&rpc).await;
  let fee_rate = rpc
    .fee_rate(FeePriority::Unimportant, u64::MAX)
    .await
    .unwrap();
  let received = sender_output.commitment().amount / 5;
  let payment = SignableTransaction::new(
    rct_type,
    fresh_outgoing_view_key(),
    vec![OutputWithDecoys::new(
      &mut OsRng,
      &rpc,
      RING_SIZE,
      rpc.latest_block_number().await.unwrap(),
      sender_output,
    )
    .await
    .unwrap()],
    vec![(address, received)],
    Change::new(sender_view, None),
    vec![],
    fee_rate,
  )
  .unwrap()
  .sign(&mut OsRng, &sender_spend)
  .unwrap();
  rpc.publish_transaction(&payment).await.unwrap();
  confirm(&rpc, payment.hash()).await;
  for (wallet, member_view) in wallets.iter_mut().zip(&views) {
    wallet.sync(&rpc, member_view).await.unwrap();
  }
  let entry = wallets[0]
    .incoming()
    .into_iter()
    .find(|entry| entry.transaction == payment.hash())
    .expect("the payment is found");
  assert_eq!(entry.amount, received);
  assert!(!entry.change);
  let regular = wallets[0]
    .spendable()
    .into_iter()
    .find(|output| output.transaction() == payment.hash())
    .expect("the payment is spendable after 10 blocks");

  // C. Signers 1 and 3 spend it; every member tracks the proposal.
  let before = wallets[1].balance();
  let (_, external) = random_wallet();
  let paid = received / 2;
  let proposal = Proposal::new(
    Network::Mainnet,
    rct_type,
    fresh_outgoing_view_key(),
    vec![1, 3],
    vec![OutputWithDecoys::new(
      &mut OsRng,
      &rpc,
      RING_SIZE,
      rpc.latest_block_number().await.unwrap(),
      regular,
    )
    .await
    .unwrap()],
    vec![(external, paid)],
    vec![],
    fee_rate,
  )
  .unwrap();
  let summary = summarize(&keys[0], &proposal).unwrap();

  // Every signer checks the proposal against its own wallet (R-01).
  assert_eq!(wallets[0].check_proposal(&proposal), Ok(()));
  // The same key and commitment at another position on chain (a burning-bug
  // duplicate a member minted with the shared view key) is refused.
  let duplicate = Proposal::new(
    Network::Mainnet,
    rct_type,
    fresh_outgoing_view_key(),
    vec![1, 3],
    vec![moved(&proposal.inputs()[0])],
    vec![(external, paid)],
    vec![],
    fee_rate,
  )
  .unwrap();
  assert!(matches!(
    wallets[0].check_proposal(&duplicate),
    Err(WalletError::Proposal(_))
  ));
  // A wallet that never scanned the output refuses it too.
  let late = GroupWallet::new(&views[0], tip + 1_000);
  assert!(matches!(
    late.check_proposal(&proposal),
    Err(WalletError::Proposal(_))
  ));

  // A member that is never shown the proposal (it was not there).
  let mut absent = wallets[1].clone();
  for (wallet, member) in wallets.iter_mut().zip(&keys) {
    wallet.track_proposal(member, &proposal).unwrap();
  }

  // While the proposal is pending, a proposal that does not replace it is
  // refused: both could be published and the group would pay twice (R-02).
  let other = wallets[0]
    .spendable()
    .into_iter()
    .next()
    .expect("an unlocked miner output");
  let other_key = other.key().compress().to_bytes();
  let latest = rpc.latest_block_number().await.unwrap();
  let unrelated = Proposal::new(
    Network::Mainnet,
    rct_type,
    fresh_outgoing_view_key(),
    vec![1, 3],
    vec![
      OutputWithDecoys::new(&mut OsRng, &rpc, RING_SIZE, latest, other.clone())
        .await
        .unwrap(),
    ],
    vec![(external, paid)],
    vec![],
    fee_rate,
  )
  .unwrap();
  assert!(matches!(
    wallets[0].check_proposal(&unrelated),
    Err(WalletError::Proposal(_))
  ));
  // One that spends one of its inputs replaces it: at most one can confirm.
  let replacing = wallets[0].replacement_inputs().unwrap();
  assert_eq!(replacing.len(), 1);
  let replacement = Proposal::new(
    Network::Mainnet,
    rct_type,
    fresh_outgoing_view_key(),
    vec![1, 3],
    vec![
      OutputWithDecoys::new(&mut OsRng, &rpc, RING_SIZE, latest, replacing[0].clone())
        .await
        .unwrap(),
      OutputWithDecoys::new(&mut OsRng, &rpc, RING_SIZE, latest, other)
        .await
        .unwrap(),
    ],
    vec![(external, paid)],
    vec![],
    fee_rate,
  )
  .unwrap();
  assert_eq!(wallets[0].check_proposal(&replacement), Ok(()));
  // Released, it no longer constrains new proposals or reserves its inputs,
  // but it is still watched (checked after it confirms, below).
  let mut released = wallets[0].clone();
  assert!(released.forget_proposal(&proposal.id()));
  assert_eq!(released.check_proposal(&unrelated), Ok(()));
  assert_eq!(released.balance().reserved, 0);
  // Approved again, it is pending again: the unrelated proposal must replace
  // it once more (a release must not become a way around R-02).
  let mut again = released.clone();
  assert_eq!(again.check_proposal(&proposal), Ok(()));
  again.track_proposal(&keys[0], &proposal).unwrap();
  assert!(matches!(
    again.check_proposal(&unrelated),
    Err(WalletError::Proposal(_))
  ));
  assert_eq!(again.balance().reserved, received);
  let reserved = wallets[1].balance();
  assert_eq!(reserved.reserved, received);
  assert_eq!(reserved.total, before.total);
  assert!(wallets[1]
    .spendable()
    .iter()
    .all(|output| output.transaction() != payment.hash()));

  let (one, three) = sign_pair(&group, &keys, &proposal, (1, 3), None);
  let spend = one.unwrap();
  assert_eq!(spend, three.unwrap());
  rpc.publish_transaction(&spend).await.unwrap();
  confirm(&rpc, spend.hash()).await;
  for (wallet, member_view) in wallets.iter_mut().zip(&views) {
    wallet.sync(&rpc, member_view).await.unwrap();
  }
  for wallet in &wallets {
    let outgoing = wallet.outgoing();
    assert_eq!(outgoing.len(), 1);
    assert_eq!(outgoing[0].transaction, spend.hash());
    assert_eq!(outgoing[0].payments, paid);
    assert_eq!(outgoing[0].fee, summary.fee);
    let spent = wallet
      .incoming()
      .into_iter()
      .find(|entry| entry.transaction == payment.hash())
      .unwrap();
    assert_eq!(spent.spent.map(|s| s.transaction), Some(spend.hash()));
    let change: Vec<_> = wallet
      .incoming()
      .into_iter()
      .filter(|entry| entry.transaction == spend.hash())
      .collect();
    assert_eq!(change.len(), 1);
    assert!(change[0].change);
    assert_eq!(change[0].amount, summary.change);
    let after = wallet.balance();
    assert_eq!(after.total, before.total - paid - summary.fee);
    assert_eq!(after.reserved, 0);
  }
  // The member who did not sign (2) holds exactly the signers' state.
  assert_eq!(wallets[0], wallets[1]);

  // A member that never saw the proposal sees the change arrive but still
  // counts the spent output, until a member that saw the spend tells it.
  absent.sync(&rpc, &views[1]).await.unwrap();
  assert!(absent.outgoing().is_empty());
  assert_eq!(absent.balance().total, before.total + summary.change);
  let records = wallets[0].spend_records();
  assert_eq!(records.len(), 1);
  assert_eq!(records[0].proposal_id(), proposal.id());
  let decoded: Vec<SpendRecord> = records
    .iter()
    .map(|record| SpendRecord::from_bytes(&record.to_bytes()).unwrap())
    .collect();
  assert_eq!(decoded, records);
  // A record that names the wrong block, or an output the transaction does
  // not reference, is refused and changes nothing.
  let mut moved = records[0].to_bytes();
  let block_at = moved.len() - 8;
  let block = u64::from_le_bytes(moved[block_at..].try_into().unwrap());
  moved[block_at..].copy_from_slice(&(block - 1).to_le_bytes());
  let untouched = absent.clone();
  let report = absent
    .learn_spends(&rpc, vec![SpendRecord::from_bytes(&moved).unwrap()])
    .await
    .unwrap();
  assert_eq!((report.learned, report.refused), (0, 1));
  assert_eq!(absent, untouched);
  let mut unrelated_key = records[0].to_bytes();
  let first_key = 1
    + 32
    + 8
    + {
      let length = u64::from_le_bytes(unrelated_key[33..41].try_into().unwrap());
      usize::try_from(length).unwrap()
    }
    + 8;
  unrelated_key[first_key..first_key + 32].copy_from_slice(&other_key);
  let report = absent
    .learn_spends(&rpc, vec![SpendRecord::from_bytes(&unrelated_key).unwrap()])
    .await
    .unwrap();
  assert_eq!((report.learned, report.refused), (0, 1));
  assert_eq!(absent, untouched);
  // The real record is checked against the chain and recorded.
  let report = absent.learn_spends(&rpc, records.clone()).await.unwrap();
  assert_eq!((report.learned, report.refused), (1, 0));
  assert_eq!(absent.balance(), wallets[1].balance());
  assert_eq!(absent.incoming(), wallets[1].incoming());
  assert_eq!(absent.outgoing(), wallets[1].outgoing());
  assert_eq!(
    absent
      .learn_spends(&rpc, records.clone())
      .await
      .unwrap()
      .known,
    1
  );
  // A member whose wallet has not reached the spend's block yet watches it,
  // and records it as its sync passes the block.
  let mut behind = GroupWallet::new(&views[1], restore);
  let report = behind.learn_spends(&rpc, records.clone()).await.unwrap();
  assert_eq!(report.watching, 1);
  behind.sync(&rpc, &views[1]).await.unwrap();
  assert_eq!(behind.outgoing(), wallets[1].outgoing());
  assert_eq!(behind.balance(), wallets[1].balance());
  // The released copy still saw the spend when it was published (R-09).
  released.sync(&rpc, &views[0]).await.unwrap();
  assert_eq!(released.outgoing().len(), 1);
  assert_eq!(released.balance().total, wallets[0].balance().total);
  assert_eq!(wallets[1], wallets[2]);

  // D. Persistence.
  let bytes = wallets[1].to_bytes();
  assert_eq!(GroupWallet::from_bytes(&bytes).unwrap(), wallets[1]);
  assert_eq!(
    GroupWallet::from_bytes(&bytes[..bytes.len() - 1]).unwrap_err(),
    WalletError::Malformed
  );
  let mut longer = bytes.clone();
  longer.push(0);
  assert_eq!(
    GroupWallet::from_bytes(&longer).unwrap_err(),
    WalletError::Malformed
  );

  // E. A real reorganization: remove the 12 newest blocks, which include
  // the group's spend, and mine 15 different ones.
  let height = wallets[0].height().unwrap();
  pop_blocks(12);
  rpc.generate_blocks(&random_wallet().1, 15).await.unwrap();
  let report = wallets[0].sync(&rpc, &view).await.unwrap();
  assert_eq!(
    report.rolled_back, 12,
    "the wallet undid exactly the replaced blocks"
  );
  assert_eq!(report.height, Some(height + 3));
  // Reference: a new wallet synced from scratch over the new chain.
  let mut fresh = GroupWallet::new(&view, restore);
  fresh.track_proposal(&keys[0], &proposal).unwrap();
  fresh.sync(&rpc, &view).await.unwrap();
  assert_eq!(
    fresh, wallets[0],
    "after the reorganization the wallet equals a fresh scan"
  );
  // The missing signer learned the payment after the fact. Once confirmed,
  // a payment that loses its block must reserve the same inputs everywhere.
  for mut wallet in [absent, behind, released] {
    let report = wallet.sync(&rpc, &view).await.unwrap();
    assert_eq!(report.rolled_back, 12);
    assert_eq!(wallet.pending_proposals(), fresh.pending_proposals());
    assert_eq!(wallet.balance(), fresh.balance());
  }

  // F. Data a malicious node could send.
  rpc.generate_blocks(&random_wallet().1, 1).await.unwrap();
  let next = rpc
    .scannable_block_by_number(wallets[0].height().unwrap() + 1)
    .await
    .unwrap();
  let untouched = wallets[0].clone();
  let mut wrong_index = next.clone();
  wrong_index.output_index_for_first_ringct_output = wrong_index
    .output_index_for_first_ringct_output
    .map(|index| index + 1);
  assert_eq!(
    wallets[0].apply_block(&view, wrong_index).unwrap_err(),
    WalletError::InvalidNode("the RingCT output index does not match the scanned chain")
  );
  let mut wrong_parent = next.clone();
  wrong_parent.block.header.previous = [7; 32];
  assert_eq!(
    wallets[0].apply_block(&view, wrong_parent).unwrap_err(),
    WalletError::InvalidNode("the block does not extend the scanned chain")
  );
  assert_eq!(wallets[0], untouched, "a refused block changes nothing");
  wallets[0].apply_block(&view, next).unwrap();

  // G. Another wallet's view pair is refused.
  assert_eq!(
    wallets[0].sync(&rpc, &random_wallet().0).await.unwrap_err(),
    WalletError::WrongWallet
  );

  // H. A pending proposal whose inputs are not spendable right now (here
  // re-locked by a reorganization) cannot be replaced: propose must say so
  // rather than skip it (W1).
  rpc.generate_blocks(&address, 1).await.unwrap();
  let coinbase_height = rpc.latest_block_number().await.unwrap();
  let fresh_coinbase = scan_range(&rpc, &view, coinbase_height..=coinbase_height)
    .await
    .pop()
    .unwrap();
  rpc.generate_blocks(&random_wallet().1, 60).await.unwrap();
  let mut blocked = wallets[0].clone();
  blocked.sync(&rpc, &view).await.unwrap();
  let latest = rpc.latest_block_number().await.unwrap();
  let stuck = Proposal::new(
    Network::Mainnet,
    rct_type,
    fresh_outgoing_view_key(),
    vec![1, 3],
    vec![
      OutputWithDecoys::new(&mut OsRng, &rpc, RING_SIZE, latest, fresh_coinbase)
        .await
        .unwrap(),
    ],
    vec![(external, paid)],
    vec![],
    fee_rate,
  )
  .unwrap();
  blocked.track_proposal(&keys[0], &stuck).unwrap();
  assert_eq!(blocked.replacement_inputs().unwrap().len(), 1);
  // The chain loses its last blocks: the coinbase is locked again.
  pop_blocks(5);
  blocked.sync(&rpc, &view).await.unwrap();
  assert!(matches!(
    blocked.replacement_inputs(),
    Err(WalletError::Proposal(_))
  ));

  println!(
    "wallet: {} incoming, balance {:?}, reorg of {} blocks matched a fresh scan",
    wallets[0].incoming().len(),
    wallets[0].balance(),
    report.rolled_back
  );
}
