//! Keys from our ceremony, used with monero-oxide's threshold CLSAG
//! (FROSTLASS, `monero_clsag::ClsagMultisig`), produce valid Monero ring
//! signatures with any `t` of the `n` members, and only with `t`.
//!
//! The ring is synthetic: no node is involved. Every message between signers
//! is serialized and parsed, as it would be on the wire.

mod common;

use core::ops::Deref as _;
use std::collections::HashMap;

use rand_core::{OsRng, RngCore as _};

use curve25519_dalek::{constants::ED25519_BASEPOINT_TABLE, EdwardsPoint, Scalar as DalekScalar};
use dkg::{Participant, ThresholdKeys};
use modular_frost::{
  sign::{
    AlgorithmMachine, PreprocessMachine as _, SignMachine as _, SignatureMachine as _,
    Writable as _,
  },
  FrostError,
};
use monero_clsag::{Clsag, ClsagContext, ClsagMultisig, Decoys};
use monero_ed25519::{Commitment, CompressedPoint, Point, Scalar};
use transcript::{RecommendedTranscript, Transcript as _};

use monero_multisig_core::{ceremony::GroupKeys, Ed25519};

use common::*;

/// Monero's ring size since the v15 hard fork (August 2022).
const RING_SIZE: u8 = 16;

/// One input to sign: a ring with the group's output at `real`, the opening
/// of that output's commitment, the mask of the pseudo-out every signer must
/// use, and the 32-byte message (the transaction's signature hash).
struct Input {
  ring: Vec<[Point; 2]>,
  real: u8,
  amount: u64,
  commitment_mask: DalekScalar,
  pseudo_out_mask: DalekScalar,
  message: [u8; 32],
  /// What Monero adds to the spend key for a given output (derivation and
  /// subaddress tweaks). Every signer applies the same offset.
  key_offset: DalekScalar,
}

impl Input {
  fn new(group: &[GroupKeys]) -> Input {
    let key_offset: DalekScalar = Scalar::random(&mut OsRng).into();
    let output_key = group[0]
      .threshold_keys()
      .clone()
      .offset(key_offset)
      .group_key()
      .0;
    let real = u8::try_from(OsRng.next_u64() % u64::from(RING_SIZE)).unwrap();
    let amount = OsRng.next_u64();
    let commitment_mask: DalekScalar = Scalar::random(&mut OsRng).into();
    let mut ring = Vec::with_capacity(usize::from(RING_SIZE));
    for position in 0..RING_SIZE {
      if position == real {
        ring.push([
          CompressedPoint::from(output_key.compress().to_bytes())
            .decompress()
            .unwrap(),
          Commitment::new(Scalar::from(commitment_mask), amount).commit(),
        ]);
      } else {
        let decoy: DalekScalar = Scalar::random(&mut OsRng).into();
        ring.push([
          CompressedPoint::from((&decoy * ED25519_BASEPOINT_TABLE).compress().to_bytes())
            .decompress()
            .unwrap(),
          Commitment::new(Scalar::random(&mut OsRng), OsRng.next_u64()).commit(),
        ]);
      }
    }
    let mut message = [0; 32];
    OsRng.fill_bytes(&mut message);
    Input {
      ring,
      real,
      amount,
      commitment_mask,
      pseudo_out_mask: Scalar::random(&mut OsRng).into(),
      message,
      key_offset,
    }
  }

  fn algorithm(&self) -> ClsagMultisig {
    let context = ClsagContext::new(
      Decoys::new(
        (1..=u64::from(RING_SIZE)).collect(),
        self.real,
        self.ring.clone(),
      )
      .unwrap(),
      Commitment::new(Scalar::from(self.commitment_mask), self.amount),
    )
    .unwrap();
    let (algorithm, mask) = ClsagMultisig::new(
      RecommendedTranscript::new(b"Monero Multisig CLSAG test"),
      context,
    );
    mask.send(self.pseudo_out_mask);
    algorithm
  }

  fn keys(&self, keys: &GroupKeys) -> ThresholdKeys<Ed25519> {
    keys.threshold_keys().clone().offset(self.key_offset)
  }

  fn compressed_ring(&self) -> Vec<[CompressedPoint; 2]> {
    self
      .ring
      .iter()
      .map(|member| [member[0].compress(), member[1].compress()])
      .collect()
  }
}

fn participant(index: u16) -> Participant {
  Participant::new(index).unwrap()
}

/// Test-only reconstruction of the output's secret key from `signers`, using
/// the library's own interpolation. Production code never does this.
fn reconstruct(group: &[GroupKeys], input: &Input, signers: &[u16]) -> DalekScalar {
  let included: Vec<_> = signers.iter().map(|index| participant(*index)).collect();
  let mut secret = DalekScalar::ZERO;
  for index in signers {
    let view = input
      .keys(&group[usize::from(*index) - 1])
      .view(included.clone())
      .unwrap();
    secret += *view.secret_share().deref();
  }
  secret
}

type Signature = (Clsag, EdwardsPoint);

/// Both rounds of signing between `signers`, through serialized messages.
/// `corrupt` replaces one signer's share on the wire with a random scalar.
fn sign(
  group: &[GroupKeys],
  input: &Input,
  signers: &[u16],
  corrupt: Option<u16>,
) -> HashMap<u16, Result<Signature, FrostError>> {
  let mut machines = HashMap::new();
  let mut preprocesses = HashMap::new();
  for index in signers {
    let machine = AlgorithmMachine::new(
      input.algorithm(),
      input.keys(&group[usize::from(*index) - 1]),
    );
    let (machine, preprocess) = machine.preprocess(&mut OsRng);
    machines.insert(*index, machine);
    preprocesses.insert(*index, preprocess.serialize());
  }

  let mut signature_machines = HashMap::new();
  let mut shares = HashMap::new();
  for (index, machine) in machines {
    let mut received = HashMap::new();
    for (other, bytes) in &preprocesses {
      if *other != index {
        let mut reader = bytes.as_slice();
        received.insert(
          participant(*other),
          machine.read_preprocess(&mut reader).unwrap(),
        );
        assert!(reader.is_empty());
      }
    }
    match machine.sign(received, &input.message) {
      Ok((machine, share)) => {
        let mut bytes = share.serialize();
        if corrupt == Some(index) {
          bytes = <[u8; 32]>::from(Scalar::random(&mut OsRng)).to_vec();
        }
        shares.insert(index, bytes);
        signature_machines.insert(index, machine);
      }
      Err(error) => {
        // Not enough signers: nothing further can run.
        return signers.iter().map(|index| (*index, Err(error))).collect();
      }
    }
  }

  let mut results = HashMap::new();
  for (index, machine) in signature_machines {
    let mut received = HashMap::new();
    for (other, bytes) in &shares {
      if *other != index {
        let mut reader = bytes.as_slice();
        received.insert(
          participant(*other),
          machine.read_share(&mut reader).unwrap(),
        );
        assert!(reader.is_empty());
      }
    }
    results.insert(index, machine.complete(received));
  }
  results
}

fn assert_valid(
  group: &[GroupKeys],
  input: &Input,
  signers: &[u16],
  results: &HashMap<u16, Result<Signature, FrostError>>,
) {
  // The key image a single holder of the whole key would compute:
  // x * Hp(x * G), with x the output's secret key.
  let secret = reconstruct(group, input, signers);
  let output_key = &secret * ED25519_BASEPOINT_TABLE;
  assert_eq!(
    Point::from(output_key).compress(),
    input.ring[usize::from(input.real)][0].compress()
  );
  let key_image: EdwardsPoint = Point::biased_hash(output_key.compress().to_bytes()).into();
  let key_image = CompressedPoint::from((key_image * secret).compress().to_bytes());

  let first = results[&signers[0]].as_ref().unwrap();
  for index in signers {
    let (clsag, pseudo_out) = results[index].as_ref().unwrap();
    assert_eq!(
      clsag, &first.0,
      "every signer must assemble the same signature"
    );
    assert_eq!(pseudo_out, &first.1);
    let pseudo_out = CompressedPoint::from(pseudo_out.compress().to_bytes());
    clsag
      .verify(
        input.compressed_ring(),
        &key_image,
        &pseudo_out,
        &input.message,
      )
      .expect("valid CLSAG under the independently computed key image");

    // Negative controls: the same signature must fail under any other key
    // image, message or ring, or the check above would prove nothing.
    let other_secret: DalekScalar = Scalar::random(&mut OsRng).into();
    let other_image = CompressedPoint::from(
      (&other_secret * ED25519_BASEPOINT_TABLE)
        .compress()
        .to_bytes(),
    );
    assert!(clsag
      .verify(
        input.compressed_ring(),
        &other_image,
        &pseudo_out,
        &input.message
      )
      .is_err());
    let mut other_message = input.message;
    other_message[0] ^= 1;
    assert!(clsag
      .verify(
        input.compressed_ring(),
        &key_image,
        &pseudo_out,
        &other_message
      )
      .is_err());
    let mut other_ring = input.compressed_ring();
    let decoy = (usize::from(input.real) + 1) % other_ring.len();
    other_ring[decoy][0] = CompressedPoint::from(
      (&other_secret * ED25519_BASEPOINT_TABLE)
        .compress()
        .to_bytes(),
    );
    assert!(clsag
      .verify(other_ring, &key_image, &pseudo_out, &input.message)
      .is_err());
  }
}

#[test]
fn every_threshold_subset_signs_a_valid_clsag() {
  for (t, n) in [(2, 2), (2, 3), (3, 5)] {
    let group = run(t, n);
    for signers in subsets(n, t) {
      let input = Input::new(&group);
      let results = sign(&group, &input, &signers, None);
      assert_valid(&group, &input, &signers, &results);
    }
  }
}

#[test]
fn more_than_threshold_signers_also_work() {
  let group = run(2, 3);
  let input = Input::new(&group);
  let signers = [1, 2, 3];
  assert_valid(
    &group,
    &input,
    &signers,
    &sign(&group, &input, &signers, None),
  );
}

#[test]
fn fewer_than_threshold_signers_cannot_sign() {
  let group = run(3, 5);
  let input = Input::new(&group);
  for result in sign(&group, &input, &[1, 4], None).values() {
    assert_eq!(
      result.as_ref().unwrap_err(),
      &FrostError::InvalidSigningSet("not enough signers")
    );
  }
}

#[test]
fn a_corrupt_share_is_attributed_to_its_signer() {
  let group = run(3, 5);
  let input = Input::new(&group);
  let signers = [2, 3, 5];
  let results = sign(&group, &input, &signers, Some(3));
  for (index, result) in &results {
    if *index != 3 {
      assert_eq!(
        result.as_ref().unwrap_err(),
        &FrostError::InvalidShare(participant(3))
      );
    }
  }
}

/// Keys sealed and opened again with `storage` still sign valid CLSAGs, with
/// a signer that never left memory and one that was restored.
#[test]
fn restored_keys_still_sign() {
  use monero_multisig_core::storage::{load_group_keys, store_group_keys, WrappingKey};
  let mut group = run(2, 3);
  let wrapping = WrappingKey::generate(&mut OsRng);
  let record = store_group_keys(&wrapping, &group[2], &mut OsRng).unwrap();
  let restored = load_group_keys(&wrapping, &record).unwrap();
  assert_eq!(restored.descriptor(), group[2].descriptor());
  assert_eq!(*restored.view_key(), *group[2].view_key());
  assert_eq!(
    restored.threshold_keys().serialize(),
    group[2].threshold_keys().serialize()
  );
  group[2] = restored;
  let mixed = group;
  let input = Input::new(&mixed);
  let results = sign(&mixed, &input, &[1, 3], None);
  assert_valid(&mixed, &input, &[1, 3], &results);
}
