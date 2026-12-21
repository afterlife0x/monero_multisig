//! In-memory harness for running ceremonies between simulated participants.
//!
//! Every message goes through `edit` hooks so tests can tamper with any
//! message in flight, exactly where a malicious relay or participant could.
#![allow(dead_code)]

use std::collections::BTreeMap;

use rand_core::OsRng;

use monero_multisig_core::{
  ceremony::{
    new_session_id, start, AwaitingCommitments, AwaitingConfirmations, AwaitingShares, GroupKeys,
  },
  CeremonyError, DeviceKeys, GroupParams, IdentitySignature, Roster,
};

/// The participants of one ceremony and what they agreed on beforehand.
pub struct Group {
  pub params: GroupParams,
  pub devices: Vec<DeviceKeys>,
  pub roster: Roster,
  pub session: [u8; 32],
}

impl Group {
  pub fn new(t: u16, n: u16) -> Group {
    let params = GroupParams::new(t, n).expect("valid parameters");
    let devices: Vec<_> = (0..n).map(|_| DeviceKeys::generate(&mut OsRng)).collect();
    let roster = Roster::new(
      params,
      devices
        .iter()
        .map(|device| device.public().clone())
        .collect(),
    )
    .expect("valid roster");
    Group {
      params,
      devices,
      roster,
      session: new_session_id(&mut OsRng),
    }
  }

  pub fn device(&self, index: u16) -> &DeviceKeys {
    &self.devices[usize::from(index) - 1]
  }
}

/// `map` without the entry of `me`.
pub fn without<V: Clone>(map: &BTreeMap<u16, V>, me: u16) -> BTreeMap<u16, V> {
  map
    .iter()
    .filter(|(index, _)| **index != me)
    .map(|(index, value)| (*index, value.clone()))
    .collect()
}

pub type Results<S> = BTreeMap<u16, Result<S, CeremonyError>>;

/// Messages keyed by recipient, then by sender.
pub type Routed = BTreeMap<u16, BTreeMap<u16, Vec<u8>>>;

/// Round 1 for every participant.
pub fn start_all(group: &Group) -> (BTreeMap<u16, AwaitingCommitments>, BTreeMap<u16, Vec<u8>>) {
  let mut states = BTreeMap::new();
  let mut messages = BTreeMap::new();
  for index in group.params.indexes() {
    let (state, message) = start(
      group.params,
      group.roster.clone(),
      index,
      group.session,
      group.device(index),
      &mut OsRng,
    )
    .expect("start");
    states.insert(index, state);
    messages.insert(index, message);
  }
  (states, messages)
}

/// Delivers each round-1 message to every other live participant, through
/// `edit(from, to, message)`.
pub fn deliver_round1(
  states: BTreeMap<u16, AwaitingCommitments>,
  messages: &BTreeMap<u16, Vec<u8>>,
  mut edit: impl FnMut(u16, u16, &mut Vec<u8>),
) -> (Results<AwaitingShares>, Routed) {
  let mut results = BTreeMap::new();
  let mut outgoing = Routed::new();
  for (me, state) in states {
    let mut received = without(messages, me);
    for (from, message) in &mut received {
      edit(*from, me, message);
    }
    match state.receive_commitments(received, &mut OsRng) {
      Ok((next, shares)) => {
        for (to, share) in shares {
          outgoing.entry(to).or_default().insert(me, share);
        }
        results.insert(me, Ok(next));
      }
      Err(error) => {
        results.insert(me, Err(error));
      }
    }
  }
  (results, outgoing)
}

/// Delivers the round-2 messages to each live participant, through
/// `edit(from, to, message)`, and collects confirmations.
pub fn deliver_round2(
  group: &Group,
  states: Results<AwaitingShares>,
  mut shares: Routed,
  mut edit: impl FnMut(u16, u16, &mut Vec<u8>),
) -> (
  Results<AwaitingConfirmations>,
  BTreeMap<u16, IdentitySignature>,
) {
  let mut results = BTreeMap::new();
  let mut confirmations = BTreeMap::new();
  for (me, state) in states {
    let state = match state {
      Ok(state) => state,
      Err(error) => {
        results.insert(me, Err(error));
        continue;
      }
    };
    let mut received = shares.remove(&me).unwrap_or_default();
    for (from, message) in &mut received {
      edit(*from, me, message);
    }
    match state.receive_shares(&received, group.device(me), &mut OsRng) {
      Ok((next, confirmation)) => {
        confirmations.insert(me, confirmation);
        results.insert(me, Ok(next));
      }
      Err(error) => {
        results.insert(me, Err(error));
      }
    }
  }
  (results, confirmations)
}

/// Delivers every confirmation to each live participant, through
/// `edit(from, to, confirmation)`.
pub fn deliver_confirmations(
  states: Results<AwaitingConfirmations>,
  confirmations: &BTreeMap<u16, IdentitySignature>,
  mut edit: impl FnMut(u16, u16, &mut IdentitySignature),
) -> Results<GroupKeys> {
  let mut results = BTreeMap::new();
  for (me, state) in states {
    let state = match state {
      Ok(state) => state,
      Err(error) => {
        results.insert(me, Err(error));
        continue;
      }
    };
    let mut received = without(confirmations, me);
    for (from, confirmation) in &mut received {
      edit(*from, me, confirmation);
    }
    results.insert(me, state.complete(&received));
  }
  results
}

/// A whole ceremony with optional tampering at each round.
pub fn run_with(
  group: &Group,
  edit_round1: impl FnMut(u16, u16, &mut Vec<u8>),
  edit_round2: impl FnMut(u16, u16, &mut Vec<u8>),
) -> Results<GroupKeys> {
  let (states, round1) = start_all(group);
  let (states, shares) = deliver_round1(states, &round1, edit_round1);
  let (states, confirmations) = deliver_round2(group, states, shares, edit_round2);
  deliver_confirmations(states, &confirmations, |_, _, _| {})
}

/// An honest ceremony for an existing group; panics if any participant fails.
pub fn run_group(group: &Group) -> Vec<GroupKeys> {
  run_with(group, |_, _, _| {}, |_, _, _| {})
    .into_values()
    .map(|result| result.expect("honest ceremony"))
    .collect()
}

/// An honest ceremony; panics if any participant fails.
pub fn run(t: u16, n: u16) -> Vec<GroupKeys> {
  let group = Group::new(t, n);
  run_with(&group, |_, _, _| {}, |_, _, _| {})
    .into_values()
    .map(|result| result.expect("honest ceremony"))
    .collect()
}

/// Every subset of `1..=n` of size `size`, in lexicographic order.
pub fn subsets(n: u16, size: u16) -> Vec<Vec<u16>> {
  fn extend(from: u16, n: u16, size: u16, current: &mut Vec<u16>, out: &mut Vec<Vec<u16>>) {
    if current.len() == usize::from(size) {
      out.push(current.clone());
      return;
    }
    for index in from..=n {
      current.push(index);
      extend(index + 1, n, size, current, out);
      current.pop();
    }
  }
  let mut out = Vec::new();
  extend(1, n, size, &mut Vec::new(), &mut out);
  out
}
