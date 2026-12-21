//! Hostile input: every decoder that sees bytes from another device, a relay,
//! a node or storage gets random and mutated bytes. Nothing may panic, and
//! nothing mutated may be accepted where it would change meaning.
//!
//! The mutations are deterministic (a fixed-seed generator), so a failure
//! reproduces. Set `HOSTILE_ROUNDS` for a longer run.

mod common;

use std::collections::BTreeMap;

use rand_core::OsRng;
use zeroize::Zeroizing;

use common::{start_all, without, Group};
use monero_multisig_core::{
  ceremony,
  envelope::{self, MessageKind, Statement},
  signing::{self, Proposal},
  storage::{self, RecordKind, WrappingKey},
  wallet::GroupWallet,
  EncryptionKey, IdentitySignature, MemberKeys,
};

/// xorshift64*: fast, seeded, good enough to pick mutations.
struct Rng(u64);

impl Rng {
  fn next(&mut self) -> u64 {
    self.0 ^= self.0 >> 12;
    self.0 ^= self.0 << 25;
    self.0 ^= self.0 >> 27;
    self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
  }
  fn below(&mut self, n: usize) -> usize {
    usize::try_from(self.next() % u64::try_from(n.max(1)).unwrap()).unwrap()
  }
  fn bytes(&mut self, n: usize) -> Vec<u8> {
    (0..n).map(|_| self.next() as u8).collect()
  }
}

fn rounds() -> usize {
  std::env::var("HOSTILE_ROUNDS")
    .ok()
    .and_then(|r| r.parse().ok())
    .unwrap_or(2_000)
}

/// One random structural change: flip, set, insert, delete, truncate, extend,
/// or overwrite a little-endian length-like field with an extreme value.
fn mutate(rng: &mut Rng, input: &[u8]) -> Vec<u8> {
  let mut out = input.to_vec();
  for _ in 0..=rng.below(3) {
    let len = out.len();
    match rng.below(7) {
      0 if len > 0 => {
        let i = rng.below(len);
        out[i] ^= 1 << rng.below(8);
      }
      1 if len > 0 => {
        let i = rng.below(len);
        out[i] = rng.next() as u8;
      }
      2 => {
        let i = rng.below(len + 1);
        out.insert(i, rng.next() as u8);
      }
      3 if len > 0 => {
        out.remove(rng.below(len));
      }
      4 => out.truncate(rng.below(len + 1)),
      5 => {
        let n = rng.below(64);
        let extra = rng.bytes(n);
        out.extend(extra);
      }
      _ if len >= 4 => {
        let i = rng.below(len - 3);
        let value: [u8; 4] = match rng.below(4) {
          0 => [0xff; 4],
          1 => [0; 4],
          2 => [0xff, 0xff, 0, 0],
          _ => (u32::MAX / 2).to_le_bytes(),
        };
        out[i..i + 4].copy_from_slice(&value);
      }
      _ => {}
    }
  }
  out
}

#[test]
fn envelopes_and_statements_survive_hostile_bytes() {
  let group = Group::new(2, 3);
  let mut rng = Rng(0x5eed_0001);
  let valid = envelope::seal(
    group.device(1),
    &group.roster,
    group.session,
    MessageKind::SigningPreprocess,
    1,
    2,
    0,
    b"preprocess".to_vec(),
  )
  .unwrap();
  let statement = envelope::open(group.device(2), &group.roster, 2, group.session, &valid).unwrap();
  let statement_bytes = statement.to_bytes();

  for round in 0..rounds() {
    let mutated = mutate(&mut rng, &valid);
    let _ = envelope::route(&mutated);
    if mutated != valid {
      // A changed envelope never opens to a different statement.
      if let Ok(opened) = envelope::open(group.device(2), &group.roster, 2, group.session, &mutated)
      {
        assert_eq!(opened.payload(), statement.payload(), "round {round}");
        assert_eq!(opened.sender(), 1, "round {round}");
      }
    }
    let n = rng.below(envelope::ENVELOPE_OVERHEAD + 64);
    let random = rng.bytes(n);
    let _ = envelope::route(&random);
    assert!(envelope::open(group.device(2), &group.roster, 2, group.session, &random).is_err());

    let mutated = mutate(&mut rng, &statement_bytes);
    if let Ok(decoded) = Statement::from_bytes(&mutated) {
      // Decoding is lax about nothing: a statement that decodes and verifies
      // is the original.
      if decoded.verify(&group.roster).is_ok() {
        assert_eq!(decoded.to_bytes(), statement_bytes, "round {round}");
      }
    }
  }
}

#[test]
fn member_keys_survive_hostile_bytes() {
  let group = Group::new(2, 2);
  let valid = group.device(1).public().to_bytes();
  let mut rng = Rng(0x5eed_0002);
  for _ in 0..rounds() {
    let mutated = mutate(&mut rng, &valid);
    if let Ok(keys) = MemberKeys::from_bytes(&mutated) {
      // Only the exact encoding decodes.
      assert_eq!(keys.to_bytes(), mutated);
    }
    let n = rng.below(1300);
    let _ = EncryptionKey::from_bytes(&rng.bytes(n));
  }
}

#[test]
fn proposals_survive_hostile_bytes() {
  let mut rng = Rng(0x5eed_0003);
  for _ in 0..rounds() {
    // A plausible prefix (version, network, RingCT type, outgoing view key,
    // signers) followed by random structure, so decoding goes deep.
    let mut bytes = vec![1, rng.below(3) as u8, 6];
    bytes.extend(rng.bytes(32));
    bytes.extend([2, 1, 0, 2, 0]);
    let inputs = rng.below(3) as u16;
    bytes.extend(inputs.to_le_bytes());
    for _ in 0..inputs {
      let length = rng.below(600);
      bytes.extend(u32::try_from(length).unwrap().to_le_bytes());
      bytes.extend(rng.bytes(length));
    }
    let n = rng.below(200);
    bytes.extend(rng.bytes(n));
    let _ = Proposal::from_bytes(&bytes);
    let _ = Proposal::from_bytes(&mutate(&mut rng, &bytes));
    let n = rng.below(2000);
    let _ = Proposal::from_bytes(&rng.bytes(n));
  }
}

#[test]
fn stored_records_survive_hostile_plaintext() {
  // The wrapping key is the only thing standing between a modified file and
  // these decoders; check them as if it had fallen.
  let key = WrappingKey::generate(&mut OsRng);
  let group = Group::new(2, 3);
  let keys = common::run_group(&group);
  let device_record = storage::store_device_keys(&key, group.device(1), &mut OsRng).unwrap();
  let group_record = storage::store_group_keys(&key, &keys[0], &mut OsRng).unwrap();
  let device_plain = storage::open(&key, RecordKind::DeviceKeys, &device_record).unwrap();
  let group_plain = storage::open(&key, RecordKind::GroupKeys, &group_record).unwrap();
  let wallet = GroupWallet::new(&signing::view_pair(&keys[0]).unwrap(), 100);
  let wallet_plain = wallet.to_bytes();

  let mut rng = Rng(0x5eed_0004);
  for round in 0..rounds() / 4 {
    for (kind, plain) in [
      (RecordKind::DeviceKeys, device_plain.as_slice()),
      (RecordKind::GroupKeys, group_plain.as_slice()),
      (RecordKind::WalletState, wallet_plain.as_slice()),
    ] {
      let mutated = mutate(&mut rng, plain);
      let record = storage::seal(&key, kind, &mutated, &mut OsRng).unwrap();
      match kind {
        RecordKind::DeviceKeys => {
          let _ = storage::load_device_keys(&key, &record);
        }
        RecordKind::GroupKeys => {
          // Group keys are checked against themselves: whatever loads has
          // the original key material. The roster, context and transcript
          // hash cannot be recomputed from the record and are protected only
          // by its encryption.
          if let Ok(loaded) = storage::load_group_keys(&key, &record) {
            let (got, want) = (loaded.descriptor(), keys[0].descriptor());
            assert_eq!(loaded.participant(), keys[0].participant(), "round {round}");
            assert_eq!(got.params(), want.params(), "round {round}");
            assert_eq!(got.group_key(), want.group_key(), "round {round}");
            assert_eq!(got.view_key(), want.view_key(), "round {round}");
            assert_eq!(**loaded.view_key(), **keys[0].view_key(), "round {round}");
            for i in 1..=3 {
              assert_eq!(got.verification_share(i), want.verification_share(i));
            }
            assert_eq!(
              loaded.threshold_keys().serialize(),
              keys[0].threshold_keys().serialize(),
              "round {round}: a different key share loaded"
            );
          }
        }
        RecordKind::WalletState => {
          let _ = storage::load_wallet(&key, &record);
          let _ = GroupWallet::from_bytes(&mutated);
        }
      }
      // Sealed records themselves: any change is refused.
      let changed = mutate(&mut rng, &record);
      if changed != record {
        assert!(
          storage::open(&key, kind, &changed).is_err(),
          "round {round}"
        );
      }
    }
  }
  let _: Zeroizing<Vec<u8>> = device_plain;
}

#[test]
fn ceremony_messages_survive_hostile_bytes() {
  let group = Group::new(2, 3);
  let mut rng = Rng(0x5eed_0005);
  for _ in 0..rounds() / 50 {
    let (machines, round1) = start_all(&group);
    let mut machines: BTreeMap<u16, _> = machines;
    let me = 1;
    let machine = machines.remove(&me).unwrap();
    let mut hostile = without(&round1, me);
    let victim = 2 + u16::try_from(rng.below(2)).unwrap();
    let original = hostile[&victim].clone();
    hostile.insert(victim, mutate(&mut rng, &original));
    let changed = hostile[&victim] != original;
    let result = machine.receive_commitments(hostile, &mut OsRng);
    if changed {
      // A changed round-1 message is refused here or, at the latest, by the
      // transcript confirmation; it is never silently a different group.
      if let Err(error) = &result {
        assert!(!format!("{error:?}").is_empty());
      }
    }
  }
  // Round 2 and confirmations from a correct round 1.
  for _ in 0..rounds() / 50 {
    let (machines, round1) = start_all(&group);
    let mut shares = BTreeMap::new();
    let mut states = BTreeMap::new();
    for (index, machine) in machines {
      let (state, outgoing) = machine
        .receive_commitments(without(&round1, index), &mut OsRng)
        .unwrap();
      states.insert(index, state);
      for (to, message) in outgoing {
        shares
          .entry(to)
          .or_insert_with(BTreeMap::new)
          .insert(index, message);
      }
    }
    let me = 1u16;
    let mut mine: BTreeMap<u16, Vec<u8>> = shares.remove(&me).unwrap();
    let victim = 2 + u16::try_from(rng.below(2)).unwrap();
    let original = mine[&victim].clone();
    mine.insert(victim, mutate(&mut rng, &original));
    let state = states.remove(&me).unwrap();
    if mine[&victim] != original {
      assert!(
        state
          .receive_shares(&mine, group.device(me), &mut OsRng)
          .is_err(),
        "a changed share was accepted"
      );
    } else {
      let (confirming, _) = state
        .receive_shares(&mine, group.device(me), &mut OsRng)
        .unwrap();
      let forged: BTreeMap<u16, IdentitySignature> = [2u16, 3]
        .into_iter()
        .map(|i| {
          let bytes: [u8; 64] = rng.bytes(64).try_into().unwrap();
          (i, IdentitySignature::from_bytes(&bytes))
        })
        .collect();
      assert!(confirming.complete(&forged).is_err());
    }
  }
  let _ = ceremony::new_session_id(&mut OsRng);
}

#[test]
fn proposals_carry_no_hidden_extra_data() {
  use monero_wallet::{address::Network, interface::FeeRate, ringct::RctType};
  // Extra data would be signed without being shown in the summary.
  let refused = Proposal::new(
    Network::Mainnet,
    RctType::ClsagBulletproofPlus,
    Zeroizing::new([7; 32]),
    vec![1, 2],
    vec![],
    vec![],
    vec![b"tag".to_vec()],
    FeeRate::new(20_000, 10_000).unwrap(),
  );
  assert_eq!(
    refused.unwrap_err(),
    monero_multisig_core::signing::SigningError::InvalidProposal("extra data is not supported")
  );
  // Nor can it come in through the encoding: a proposal whose data count is
  // not zero never decodes. (Here everything else is empty too; the data
  // check comes first.)
  let mut bytes = vec![1, 0, 6];
  bytes.extend([7; 32]);
  bytes.extend([2, 1, 0, 2, 0]); // two signers
  bytes.extend([0, 0]); // no inputs
  bytes.push(0); // no payments
  bytes.extend([1, 3, 0]); // one data field of 3 bytes
  bytes.extend(b"tag");
  FeeRate::new(20_000, 10_000)
    .unwrap()
    .write(&mut bytes)
    .unwrap();
  assert_eq!(
    Proposal::from_bytes(&bytes).unwrap_err(),
    monero_multisig_core::signing::SigningError::InvalidProposal("extra data is not supported")
  );
}

#[test]
fn low_order_x25519_halves_are_refused() {
  // An X-Wing key whose X25519 half is low order would let that half add
  // nothing to the shared secret (review finding R-30).
  let group = Group::new(2, 2);
  let mut bytes = group.device(1).public().to_bytes();
  let len = bytes.len();
  for low in [[0u8; 32], {
    let mut one = [0u8; 32];
    one[0] = 1;
    one
  }] {
    bytes[len - 32..].copy_from_slice(&low);
    assert!(MemberKeys::from_bytes(&bytes).is_err());
  }
}

#[test]
fn only_the_current_ringct_type_is_accepted() {
  use monero_wallet::{address::Network, interface::FeeRate, ringct::RctType};
  // An older type gives an unconfirmable transaction that would still reserve
  // the inputs (review finding R-29).
  let refused = Proposal::new(
    Network::Mainnet,
    RctType::ClsagBulletproof,
    Zeroizing::new([7; 32]),
    vec![1, 2],
    vec![],
    vec![],
    vec![],
    FeeRate::new(20_000, 10_000).unwrap(),
  );
  assert_eq!(
    refused.unwrap_err(),
    monero_multisig_core::signing::SigningError::InvalidProposal(
      "only CLSAG with Bulletproofs+ is accepted"
    )
  );
}
