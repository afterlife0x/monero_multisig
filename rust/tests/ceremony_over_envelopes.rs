//! The whole ceremony with every message inside an envelope: signed by its
//! sender, encrypted to its recipient, and recorded in the recipient's inbox.
//! An equivocating participant is then not only detected but identified.

mod common;

use std::collections::BTreeMap;

use rand_core::OsRng;

use monero_multisig_core::{
  ceremony::{start, AwaitingCommitments, AwaitingShares, GroupKeys},
  envelope::{
    open, seal, seal_statement, Delivery, Inbox, InboxError, MessageKind, Statement,
    ENVELOPE_OVERHEAD,
  },
  CeremonyError, IdentitySignature,
};

use common::*;

/// A participant's view of the network: its inbox and the bytes it received.
struct Endpoint {
  inbox: Inbox,
  bytes_received: usize,
}

impl Endpoint {
  fn new(group: &Group) -> Endpoint {
    Endpoint {
      inbox: Inbox::new(group.session),
      bytes_received: 0,
    }
  }

  /// Opens an envelope addressed to `me` and records it; panics on anything
  /// but a new, valid statement.
  fn receive(&mut self, group: &Group, me: u16, envelope: &[u8]) -> Statement {
    self.bytes_received += envelope.len();
    let statement =
      open(group.device(me), &group.roster, me, group.session, envelope).expect("valid envelope");
    assert_eq!(
      self.inbox.deliver(statement.clone()).expect("no conflict"),
      Delivery::New
    );
    statement
  }
}

fn envelope(group: &Group, kind: MessageKind, from: u16, to: u16, payload: Vec<u8>) -> Vec<u8> {
  seal(
    group.device(from),
    &group.roster,
    group.session,
    kind,
    from,
    to,
    0,
    payload,
  )
  .expect("seal")
}

fn signature(statement: &Statement) -> IdentitySignature {
  IdentitySignature::from_bytes(
    statement
      .payload()
      .try_into()
      .expect("64-byte confirmation"),
  )
}

#[test]
fn honest_ceremony_over_envelopes() {
  for (t, n) in [(2, 3), (3, 5)] {
    let group = Group::new(t, n);
    let mut endpoints: BTreeMap<u16, Endpoint> = group
      .params
      .indexes()
      .map(|index| (index, Endpoint::new(&group)))
      .collect();

    // Round 1, broadcast.
    let mut states: BTreeMap<u16, AwaitingCommitments> = BTreeMap::new();
    let mut round1: BTreeMap<u16, Vec<u8>> = BTreeMap::new();
    for index in group.params.indexes() {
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
      round1.insert(index, message);
    }
    let mut received: BTreeMap<u16, BTreeMap<u16, Vec<u8>>> = BTreeMap::new();
    for (from, message) in &round1 {
      for to in group.params.indexes().filter(|to| to != from) {
        let sealed = envelope(
          &group,
          MessageKind::CeremonyCommitments,
          *from,
          to,
          message.clone(),
        );
        let statement = endpoints.get_mut(&to).unwrap().receive(&group, to, &sealed);
        received
          .entry(to)
          .or_default()
          .insert(*from, statement.payload().to_vec());
      }
    }

    // Round 2, unicast.
    let mut next: BTreeMap<u16, AwaitingShares> = BTreeMap::new();
    let mut shares: BTreeMap<u16, BTreeMap<u16, Vec<u8>>> = BTreeMap::new();
    for (index, state) in states {
      let (state, outgoing) = state
        .receive_commitments(received.remove(&index).unwrap(), &mut OsRng)
        .unwrap();
      next.insert(index, state);
      for (to, share) in outgoing {
        let sealed = envelope(&group, MessageKind::CeremonyShare, index, to, share);
        let statement = endpoints.get_mut(&to).unwrap().receive(&group, to, &sealed);
        shares
          .entry(to)
          .or_default()
          .insert(index, statement.payload().to_vec());
      }
    }

    // Confirmations, broadcast.
    let mut confirming = BTreeMap::new();
    let mut confirmations: BTreeMap<u16, BTreeMap<u16, IdentitySignature>> = BTreeMap::new();
    for (index, state) in next {
      let (state, confirmation) = state
        .receive_shares(
          &shares.remove(&index).unwrap(),
          group.device(index),
          &mut OsRng,
        )
        .unwrap();
      confirming.insert(index, state);
      for to in group.params.indexes().filter(|to| *to != index) {
        let sealed = envelope(
          &group,
          MessageKind::CeremonyConfirmation,
          index,
          to,
          confirmation.to_bytes().to_vec(),
        );
        let statement = endpoints.get_mut(&to).unwrap().receive(&group, to, &sealed);
        confirmations
          .entry(to)
          .or_default()
          .insert(index, signature(&statement));
      }
    }

    let keys: Vec<GroupKeys> = confirming
      .into_iter()
      .map(|(index, state)| state.complete(&confirmations[&index]).unwrap())
      .collect();
    for member in &keys {
      assert_eq!(member.descriptor(), keys[0].descriptor());
    }

    // What each participant received, in envelopes, for the README.
    let per_participant = endpoints[&1].bytes_received;
    let messages = 3 * (usize::from(n) - 1);
    println!(
      "{t}-of-{n}: {per_participant} bytes received per participant in {messages} envelopes \
       ({} bytes of envelope overhead each)",
      ENVELOPE_OVERHEAD
    );
  }
}

/// Participant 3 sends a different signed round-1 statement to each honest
/// participant. The transcript confirmation makes both refuse to complete;
/// echoing the round-1 statements they received then proves who
/// equivocated.
#[test]
fn an_equivocator_is_identified() {
  let group = Group::new(2, 3);
  let mut endpoints: BTreeMap<u16, Endpoint> = [1, 2]
    .into_iter()
    .map(|index| (index, Endpoint::new(&group)))
    .collect();

  let mut honest = BTreeMap::new();
  let mut round1 = BTreeMap::new();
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
    honest.insert(index, state);
    round1.insert(index, message);
  }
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

  // Round 1 between the honest participants, and the two versions from 3.
  let mut received: BTreeMap<u16, BTreeMap<u16, Vec<u8>>> = BTreeMap::new();
  for (from, to) in [(1, 2), (2, 1)] {
    let sealed = envelope(
      &group,
      MessageKind::CeremonyCommitments,
      from,
      to,
      round1[&from].clone(),
    );
    let statement = endpoints.get_mut(&to).unwrap().receive(&group, to, &sealed);
    received
      .entry(to)
      .or_default()
      .insert(from, statement.payload().to_vec());
  }
  for (to, version) in [(1, &message_a), (2, &message_b)] {
    let sealed = envelope(
      &group,
      MessageKind::CeremonyCommitments,
      3,
      to,
      version.clone(),
    );
    let statement = endpoints.get_mut(&to).unwrap().receive(&group, to, &sealed);
    received
      .entry(to)
      .or_default()
      .insert(3, statement.payload().to_vec());
  }

  // Round 2: the honest participants and the version of 3 each one saw.
  let (one, from_one) = honest
    .remove(&1)
    .unwrap()
    .receive_commitments(received.remove(&1).unwrap(), &mut OsRng)
    .unwrap();
  let (two, from_two) = honest
    .remove(&2)
    .unwrap()
    .receive_commitments(received.remove(&2).unwrap(), &mut OsRng)
    .unwrap();
  let (_, from_a) = bad_a
    .receive_commitments(round1.clone(), &mut OsRng)
    .unwrap();
  let (_, from_b) = bad_b
    .receive_commitments(round1.clone(), &mut OsRng)
    .unwrap();
  let mut shares: BTreeMap<u16, BTreeMap<u16, Vec<u8>>> = BTreeMap::new();
  for (from, to, share) in [
    (1, 2, from_one[&2].clone()),
    (2, 1, from_two[&1].clone()),
    (3, 1, from_a[&1].clone()),
    (3, 2, from_b[&2].clone()),
  ] {
    let sealed = envelope(&group, MessageKind::CeremonyShare, from, to, share);
    let statement = endpoints.get_mut(&to).unwrap().receive(&group, to, &sealed);
    shares
      .entry(to)
      .or_default()
      .insert(from, statement.payload().to_vec());
  }
  let (one, confirm_one) = one
    .receive_shares(&shares[&1], group.device(1), &mut OsRng)
    .unwrap();
  let (two, confirm_two) = two
    .receive_shares(&shares[&2], group.device(2), &mut OsRng)
    .unwrap();

  // Detection: neither honest participant completes.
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

  // Identification: each honest participant echoes the round-1 statement it
  // received from 3 to the other one.
  for (me, other) in [(1u16, 2u16), (2, 1)] {
    let from_three = endpoints[&other]
      .inbox
      .get(MessageKind::CeremonyCommitments, 3, 0, 0)
      .unwrap()
      .clone();
    let echoed = seal_statement(&from_three, &group.roster, me).unwrap();
    let statement = open(group.device(me), &group.roster, me, group.session, &echoed).unwrap();
    match endpoints.get_mut(&me).unwrap().inbox.deliver(statement) {
      Err(InboxError::Equivocation(proof)) => {
        assert_eq!(
          proof.verify(&group.roster).unwrap(),
          3,
          "participant {me} must blame 3"
        );
      }
      other => panic!("participant {me}: expected a proof, got {other:?}"),
    }
  }
}
