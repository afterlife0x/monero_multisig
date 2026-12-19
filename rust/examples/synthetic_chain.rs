//! Test fixture for test/offline_signing.dart. Linked, unmined blocks,
//! one miner output per block. No network, stored keys or real funds.
use std::{fmt::Write, io::Read};

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT as G;
use monero_wallet::{
  address::{MoneroAddress, Network},
  block::{Block, BlockHeader},
  ed25519::{Commitment, Point, Scalar},
  transaction::{Input, Output, Pruned, Timelock, Transaction, TransactionPrefix},
};
use rand_core::OsRng;

fn hex(bytes: &[u8]) -> String {
  let mut result = String::with_capacity(bytes.len() * 2);
  for byte in bytes {
    write!(result, "{byte:02x}").unwrap();
  }
  result
}

const START: usize = 1500;
const TIP: usize = START + 60;

fn emit(
  height: usize,
  previous: [u8; 32],
  address: Option<&MoneroAddress>,
  transactions: Vec<[u8; 32]>,
) -> [u8; 32] {
  let r = Scalar::random(&mut OsRng).into();
  let mut extra = vec![1];
  extra.extend((r * G).compress().to_bytes());
  // Only the first scanned output belongs to the test group.
  let key = if let Some(address) = address {
    let mut derivation = (r * address.view().into())
      .mul_by_cofactor()
      .compress()
      .to_bytes()
      .to_vec();
    derivation.push(0); // output index within the miner transaction
    address.spend().into() + Scalar::hash(&derivation).into() * G
  } else {
    Scalar::random(&mut OsRng).into() * G
  };
  let key = Point::from(key).compress();
  let mut commitment = Commitment::zero();
  commitment.amount = 5_000_000_000_000 + height as u64;
  let miner = Transaction::V2 {
    prefix: TransactionPrefix {
      additional_timelock: Timelock::Block(height + 60),
      inputs: vec![Input::Gen(height)],
      outputs: vec![Output {
        amount: Some(commitment.amount),
        key,
        view_tag: None,
      }],
      extra,
    },
    proofs: None,
  };
  let txid = miner.hash();
  let block = Block::new(
    BlockHeader {
      hardfork_version: 16,
      hardfork_signal: 16,
      timestamp: 1_700_000_000 + 120 * height as u64,
      previous,
      nonce: 0,
    },
    miner,
    transactions,
  )
  .unwrap();
  let hash = block.hash();
  println!(
    "{} {} {} {} {}",
    hex(&key.to_bytes()),
    hex(&commitment.commit().compress().to_bytes()),
    hex(&txid),
    hex(&hash),
    if height >= START {
      hex(&block.serialize())
    } else {
      String::from("-")
    }
  );
  hash
}

fn main() {
  let arg = std::env::args().nth(1).unwrap();
  if arg == "--fork" {
    // Two possible tips over the same parent. The first includes the
    // freshly signed transaction. The second replaces it with an empty block.
    let mut input = std::io::stdin().lock();
    let mut parent = [0; 32];
    input.read_exact(&mut parent).unwrap();
    let tx = Transaction::read(&mut input).unwrap();
    let id = tx.hash();
    let count = tx.prefix().outputs.len();
    let hash = tx.prunable_hash().unwrap();
    let pruned = Transaction::<Pruned>::from(tx);
    emit(TIP + 1, parent, None, vec![id]);
    emit(TIP + 1, parent, None, vec![]);
    println!(
      "{} {} {} {}",
      count,
      hex(&id),
      hex(&hash),
      hex(&pruned.serialize())
    );
    return;
  }
  let address = MoneroAddress::from_str(Network::Stagenet, &arg).unwrap();
  let mut previous = [0; 32];
  for height in 0..=TIP {
    previous = emit(
      height,
      previous,
      (height == START).then_some(&address),
      vec![],
    );
  }
}
