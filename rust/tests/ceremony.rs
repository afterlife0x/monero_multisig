//! Group creation: correctness, and failure under every tampering the
//! harness can model.

mod common;

use core::ops::Deref as _;
use std::collections::BTreeMap;

use rand_core::OsRng;

use ciphersuite::{group::GroupEncoding as _, Ciphersuite};
use dkg::Participant;

use monero_multisig_core::{
  ceremony::{start, GroupKeys},
  CeremonyError, DeviceKeys, Ed25519, GroupParams, IdentityKey, IdentitySignature, KeyError,
  MemberKeys, Roster, MAX_PARTICIPANTS,
};

use common::*;

type Scalar = <Ed25519 as Ciphersuite>::F;

fn participants(indexes: &[u16]) -> Vec<Participant> {
  indexes
    .iter()
    .map(|index| Participant::new(*index).expect("non-zero"))
    .collect()
}

/// Checks that every participant holds the same group, that each share
/// matches its verification share, and that `subsets` of size `t` interpolate
/// the group key while smaller sets cannot form a view.
fn check_group(keys: &[GroupKeys], subsets_to_check: &[Vec<u16>]) {
  let descriptor = keys[0].descriptor().clone();
  let params = descriptor.params();
  assert_eq!(keys.len(), usize::from(params.participants()));
  for (position, participant_keys) in keys.iter().enumerate() {
    assert_eq!(usize::from(participant_keys.participant()), position + 1);
    assert_eq!(
      participant_keys.descriptor(),
      &descriptor,
      "every member must hold the same group"
    );
    let share = *participant_keys
      .threshold_keys()
      .original_secret_share()
      .deref();
    assert_eq!(
      (Ed25519::generator() * share).to_bytes(),
      descriptor
        .verification_share(participant_keys.participant())
        .expect("share exists"),
    );
    // Every member holds the same, non-zero private view key, matching the
    // public view key of the descriptor.
    let view_key = *participant_keys.view_key().deref();
    assert_eq!(view_key, *keys[0].view_key().deref());
    assert_ne!(view_key, Scalar::ZERO);
    assert_eq!(
      (Ed25519::generator() * view_key).to_bytes(),
      descriptor.view_key()
    );
  }
  assert_ne!(
    descriptor.view_key(),
    descriptor.group_key(),
    "view and spend keys must be independent"
  );

  for subset in subsets_to_check {
    assert_eq!(subset.len(), usize::from(params.threshold()));
    let included = participants(subset);
    let mut secret = Scalar::ZERO;
    for index in subset {
      let view = keys[usize::from(*index) - 1]
        .threshold_keys()
        .view(included.clone())
        .expect("t signers form a view");
      secret += *view.secret_share().deref();
    }
    assert_eq!(
      (Ed25519::generator() * secret).to_bytes(),
      descriptor.group_key()
    );
  }

  let too_few = participants(&(1..params.threshold()).collect::<Vec<_>>());
  assert!(
    keys[0].threshold_keys().view(too_few).is_err(),
    "t - 1 signers must not form a view"
  );
}

fn assert_nobody_completed(results: &Results<GroupKeys>) {
  for (index, result) in results {
    assert!(
      result.is_err(),
      "participant {index} obtained keys from a tampered ceremony"
    );
  }
}

#[test]
fn honest_ceremonies_agree_and_interpolate() {
  for (t, n) in [(2, 2), (2, 3), (3, 3), (3, 5), (4, 7)] {
    let keys = run(t, n);
    check_group(&keys, &subsets(n, t));
  }
}

#[test]
fn largest_supported_groups_work() {
  for t in [2, MAX_PARTICIPANTS] {
    let keys = run(t, MAX_PARTICIPANTS);
    let last: Vec<u16> = ((MAX_PARTICIPANTS - t + 1)..=MAX_PARTICIPANTS).collect();
    let first: Vec<u16> = (1..=t).collect();
    check_group(&keys, &[first, last]);
  }
}

#[test]
fn tampering_with_round1_never_yields_keys() {
  let group = Group::new(2, 3);
  let (_, round1) = start_all(&group);
  let length = round1[&2].len();
  for position in [0, 1, 31, 32, length / 2, length - 33, length - 1] {
    let group = Group::new(2, 3);
    let results = run_with(
      &group,
      |from, to, message| {
        if from == 2 && to == 1 {
          message[position] ^= 1;
        }
      },
      |_, _, _| {},
    );
    assert_nobody_completed(&results);
    match &results[&1] {
      Err(CeremonyError::Malformed { participant })
      | Err(CeremonyError::InvalidCommitments { participant }) => {
        assert_eq!(*participant, 2, "position {position}")
      }
      // A change the first round cannot detect must still break the ceremony
      // later, which `assert_nobody_completed` checked.
      Err(_) => {}
      Ok(_) => unreachable!(),
    }
  }
}

#[test]
fn tampering_with_a_share_names_its_sender() {
  let group = Group::new(2, 3);
  let (states, round1) = start_all(&group);
  let (_, shares) = deliver_round1(states, &round1, |_, _, _| {});
  let length = shares[&1][&2].len();
  for position in [0, length / 2, length - 1] {
    let group = Group::new(2, 3);
    let results = run_with(
      &group,
      |_, _, _| {},
      |from, to, message| {
        if from == 2 && to == 1 {
          message[position] ^= 1;
        }
      },
    );
    assert_nobody_completed(&results);
    match &results[&1] {
      Err(CeremonyError::Malformed { participant })
      | Err(CeremonyError::InvalidShare { participant, .. })
      | Err(CeremonyError::InvalidViewContribution { participant }) => {
        assert_eq!(*participant, 2, "position {position}")
      }
      other => panic!("position {position}: unexpected result {other:?}"),
    }
  }
}

/// The view-key contribution in round 2 must open the commitment sent in
/// round 1.
#[test]
fn view_contributions_are_bound_to_commitments() {
  let group = Group::new(2, 3);
  let results = run_with(
    &group,
    |_, _, _| {},
    |from, to, message| {
      if from == 2 && to == 1 {
        // The least significant byte of the 32-byte contribution: the value
        // changes by one and stays canonical.
        let position = message.len() - 32;
        message[position] ^= 1;
      }
    },
  );
  assert_nobody_completed(&results);
  assert_eq!(
    results[&1].as_ref().unwrap_err(),
    &CeremonyError::InvalidViewContribution { participant: 2 }
  );
}

#[test]
fn trailing_bytes_are_rejected() {
  let group = Group::new(2, 3);
  let results = run_with(
    &group,
    |from, to, message| {
      if from == 2 && to == 1 {
        message.push(0);
      }
    },
    |_, _, _| {},
  );
  assert_nobody_completed(&results);
  assert_eq!(
    results[&1].as_ref().unwrap_err(),
    &CeremonyError::Malformed { participant: 2 }
  );
}

/// Participant 3 sends different round-1 messages to participants 1 and 2,
/// running two internally consistent ceremonies. Each honest participant's
/// shares verify, so only the transcript confirmation can catch it.
#[test]
fn equivocation_is_detected() {
  let group = Group::new(2, 3);
  let (mut honest, round1) = {
    let mut states = BTreeMap::new();
    let mut messages = BTreeMap::new();
    for index in [1, 2] {
      let (state, message) = start(
        group.params,
        group.roster.clone(),
        index,
        group.session,
        group.device(index),
        &mut OsRng,
      )
      .unwrap();
      states.insert(index, state);
      messages.insert(index, message);
    }
    (states, messages)
  };
  let (bad_a, message_a) = start(
    group.params,
    group.roster.clone(),
    3,
    group.session,
    group.device(3),
    &mut OsRng,
  )
  .unwrap();
  let (bad_b, message_b) = start(
    group.params,
    group.roster.clone(),
    3,
    group.session,
    group.device(3),
    &mut OsRng,
  )
  .unwrap();
  assert_ne!(message_a, message_b);

  let honest_round1 = |me: u16, from_three: &Vec<u8>| {
    let mut received = without(&round1, me);
    received.insert(3, from_three.clone());
    received
  };
  let (one, from_one) = honest
    .remove(&1)
    .unwrap()
    .receive_commitments(honest_round1(1, &message_a), &mut OsRng)
    .unwrap();
  let (two, from_two) = honest
    .remove(&2)
    .unwrap()
    .receive_commitments(honest_round1(2, &message_b), &mut OsRng)
    .unwrap();
  let (bad_a, from_a) = bad_a
    .receive_commitments(round1.clone(), &mut OsRng)
    .unwrap();
  let (bad_b, from_b) = bad_b
    .receive_commitments(round1.clone(), &mut OsRng)
    .unwrap();

  let shares_for = |me: u16,
                    other: u16,
                    from_other: &BTreeMap<u16, Vec<u8>>,
                    from_three: &BTreeMap<u16, Vec<u8>>| {
    BTreeMap::from([
      (other, from_other[&me].clone()),
      (3, from_three[&me].clone()),
    ])
  };
  // Each honest participant only sees one consistent ceremony, so its shares
  // verify and it reaches the confirmation step.
  let (one, confirm_one) = one
    .receive_shares(
      &shares_for(1, 2, &from_two, &from_a),
      group.device(1),
      &mut OsRng,
    )
    .unwrap();
  let (two, confirm_two) = two
    .receive_shares(
      &shares_for(2, 1, &from_one, &from_b),
      group.device(2),
      &mut OsRng,
    )
    .unwrap();
  assert_ne!(
    one.transcript_hash(),
    two.transcript_hash(),
    "the two honest views must differ"
  );

  // The equivocator's own states each hold one of its two encryption keys,
  // so neither can decrypt the share the other honest participant encrypted
  // to the other key.
  let to_three = BTreeMap::from([(1, from_one[&3].clone()), (2, from_two[&3].clone())]);
  assert!(matches!(
    bad_a.receive_shares(&to_three, group.device(3), &mut OsRng),
    Err(CeremonyError::InvalidShare { participant: 2, .. })
  ));
  assert!(matches!(
    bad_b.receive_shares(&to_three, group.device(3), &mut OsRng),
    Err(CeremonyError::InvalidShare { participant: 1, .. })
  ));
  // A real attacker is not limited to this API and can sign whatever it
  // wants as participant 3. That cannot help: completing requires every
  // confirmation, and each honest participant's confirmation fails at the
  // other honest participant.
  let anything = IdentitySignature::from_bytes(&[3; 64]);
  assert_eq!(
    one
      .complete(&BTreeMap::from([(2, confirm_two), (3, anything)]))
      .unwrap_err(),
    CeremonyError::ConfirmationInvalid { participant: 2 }
  );
  assert_eq!(
    two
      .complete(&BTreeMap::from([(1, confirm_one), (3, anything)]))
      .unwrap_err(),
    CeremonyError::ConfirmationInvalid { participant: 1 }
  );
}

#[test]
fn confirmations_are_bound_to_identities() {
  let group = Group::new(2, 3);
  let (states, round1) = start_all(&group);
  let (states, shares) = deliver_round1(states, &round1, |_, _, _| {});
  let (states, confirmations) = deliver_round2(&group, states, shares, |_, _, _| {});

  // Participant 3's valid confirmation presented as participant 2's.
  let swapped = deliver_confirmations(states, &confirmations, |from, to, confirmation| {
    if from == 2 && to == 1 {
      *confirmation = confirmations[&3];
    }
  });
  assert_eq!(
    swapped[&1].as_ref().unwrap_err(),
    &CeremonyError::ConfirmationInvalid { participant: 2 }
  );
  assert!(
    swapped[&2].is_ok() && swapped[&3].is_ok(),
    "the untouched members still agree"
  );

  // Random bytes instead of a signature.
  let group = Group::new(2, 3);
  let (states, round1) = start_all(&group);
  let (states, shares) = deliver_round1(states, &round1, |_, _, _| {});
  let (states, confirmations) = deliver_round2(&group, states, shares, |_, _, _| {});
  let forged = deliver_confirmations(states, &confirmations, |from, to, confirmation| {
    if from == 3 && to == 2 {
      *confirmation = IdentitySignature::from_bytes(&[7; 64]);
    }
  });
  assert_eq!(
    forged[&2].as_ref().unwrap_err(),
    &CeremonyError::ConfirmationInvalid { participant: 3 }
  );
}

#[test]
fn different_sessions_cannot_form_a_group() {
  let group = Group::new(2, 3);
  let mut states = BTreeMap::new();
  let mut messages = BTreeMap::new();
  for index in group.params.indexes() {
    // Participant 1 was given another session id.
    let session = if index == 1 { [9; 32] } else { group.session };
    let (state, message) = start(
      group.params,
      group.roster.clone(),
      index,
      session,
      group.device(index),
      &mut OsRng,
    )
    .unwrap();
    states.insert(index, state);
    messages.insert(index, message);
  }
  let (states, shares) = deliver_round1(states, &messages, |_, _, _| {});
  assert_eq!(
    states[&2].as_ref().unwrap_err(),
    &CeremonyError::InvalidCommitments { participant: 1 }
  );
  assert_eq!(
    states[&3].as_ref().unwrap_err(),
    &CeremonyError::InvalidCommitments { participant: 1 }
  );
  assert!(matches!(
    states[&1],
    Err(CeremonyError::InvalidCommitments { .. })
  ));
  let (states, confirmations) = deliver_round2(&group, states, shares, |_, _, _| {});
  assert_nobody_completed(&deliver_confirmations(states, &confirmations, |_, _, _| {}));
}

#[test]
fn message_sets_must_be_exact() {
  let group = Group::new(2, 3);
  let fresh = || {
    let (states, messages) = start_all(&group);
    (
      states.into_iter().next().map(|(_, state)| state).unwrap(),
      messages,
    )
  };

  let (state, messages) = fresh();
  let missing = BTreeMap::from([(2, messages[&2].clone())]);
  assert_eq!(
    state.receive_commitments(missing, &mut OsRng).unwrap_err(),
    CeremonyError::MissingParticipant(3)
  );

  let (state, messages) = fresh();
  assert_eq!(
    state.receive_commitments(messages, &mut OsRng).unwrap_err(),
    CeremonyError::UnexpectedParticipant(1)
  );

  let (state, messages) = fresh();
  let mut unknown = without(&messages, 1);
  unknown.insert(4, messages[&2].clone());
  assert_eq!(
    state.receive_commitments(unknown, &mut OsRng).unwrap_err(),
    CeremonyError::UnexpectedParticipant(4)
  );
}

#[test]
fn parameters_and_identities_are_validated() {
  for (t, n) in [(0, 0), (1, 3), (3, 2), (2, MAX_PARTICIPANTS + 1)] {
    assert!(
      matches!(
        GroupParams::new(t, n),
        Err(CeremonyError::InvalidParameters(_))
      ),
      "{t}-of-{n}"
    );
  }
  for (t, n) in [
    (2, 2),
    (2, MAX_PARTICIPANTS),
    (MAX_PARTICIPANTS, MAX_PARTICIPANTS),
  ] {
    assert!(GroupParams::new(t, n).is_ok(), "{t}-of-{n}");
  }

  let params = GroupParams::new(2, 3).unwrap();
  let devices: Vec<_> = (0..3).map(|_| DeviceKeys::generate(&mut OsRng)).collect();
  let keys: Vec<MemberKeys> = devices
    .iter()
    .map(|device| device.public().clone())
    .collect();
  assert!(matches!(
    Roster::new(params, keys[..2].to_vec()),
    Err(CeremonyError::InvalidRoster(_))
  ));
  assert!(matches!(
    Roster::new(
      params,
      vec![keys[0].clone(), keys[1].clone(), keys[0].clone()]
    ),
    Err(CeremonyError::InvalidRoster(_))
  ));
  // The same identity with another encryption key, and the reverse.
  let same_identity = MemberKeys::new(*keys[0].identity(), keys[2].encryption().clone());
  assert!(matches!(
    Roster::new(
      params,
      vec![keys[0].clone(), keys[1].clone(), same_identity]
    ),
    Err(CeremonyError::InvalidRoster(_))
  ));
  let same_encryption = MemberKeys::new(*keys[2].identity(), keys[0].encryption().clone());
  assert!(matches!(
    Roster::new(
      params,
      vec![keys[0].clone(), keys[1].clone(), same_encryption]
    ),
    Err(CeremonyError::InvalidRoster(_))
  ));
  let roster = Roster::new(params, keys.clone()).unwrap();

  // The local device must be the roster entry of the local participant.
  assert_eq!(
    start(params, roster.clone(), 1, [0; 32], &devices[1], &mut OsRng).unwrap_err(),
    CeremonyError::DeviceNotInRoster
  );
  for index in [0, 4] {
    assert_eq!(
      start(
        params,
        roster.clone(),
        index,
        [0; 32],
        &devices[0],
        &mut OsRng
      )
      .unwrap_err(),
      CeremonyError::UnknownParticipant(index)
    );
  }

  // The neutral element has small order and is not a usable identity.
  let mut neutral = [0; 32];
  neutral[0] = 1;
  assert_eq!(
    IdentityKey::from_bytes(&neutral).unwrap_err(),
    KeyError::InvalidIdentityKey
  );
  assert_eq!(
    IdentityKey::from_bytes(&keys[0].identity().to_bytes()).unwrap(),
    *keys[0].identity()
  );
  // Member keys survive their encoding.
  assert_eq!(
    MemberKeys::from_bytes(&keys[1].to_bytes()).unwrap(),
    keys[1]
  );
}

#[test]
fn the_wrong_device_cannot_confirm() {
  let group = Group::new(2, 3);
  let (states, round1) = start_all(&group);
  let (mut states, shares) = deliver_round1(states, &round1, |_, _, _| {});
  let state = states.remove(&1).unwrap().unwrap();
  let received = shares[&1].clone();
  assert_eq!(
    state
      .receive_shares(&received, group.device(2), &mut OsRng)
      .unwrap_err(),
    CeremonyError::DeviceNotInRoster
  );
}
