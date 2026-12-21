//! Envelopes: confidentiality and integrity of every byte, binding of the
//! statement to its sender, session, kind and recipient, and proofs of
//! equivocation.

mod common;

use rand_core::OsRng;

use monero_multisig_core::{
  envelope::{
    open, route, seal, seal_statement, Delivery, EnvelopeError, EquivocationProof, Inbox,
    InboxError, MessageKind, Statement, ENVELOPE_OVERHEAD, MAX_PAYLOAD,
    SUITE_XWING_SHA256_CHACHA20POLY1305,
  },
  DeviceKeys, GroupParams, Roster,
};

use common::*;

const SESSION: [u8; 32] = [7; 32];
const KINDS: [MessageKind; 6] = [
  MessageKind::CeremonyCommitments,
  MessageKind::CeremonyShare,
  MessageKind::CeremonyConfirmation,
  MessageKind::SigningProposal,
  MessageKind::SigningPreprocess,
  MessageKind::SigningShare,
];

fn sealed(group: &Group, kind: MessageKind, from: u16, to: u16, payload: &[u8]) -> Vec<u8> {
  seal(
    group.device(from),
    &group.roster,
    SESSION,
    kind,
    from,
    to,
    0,
    payload.to_vec(),
  )
  .expect("seal")
}

#[test]
fn the_suite_is_the_standard_one() {
  use hpke::{aead::Aead as _, kdf::Kdf as _, Kem as _};
  // HPKE identifiers (RFC 9180 and draft-ietf-hpke-pq): X-Wing, HKDF-SHA256,
  // ChaCha20-Poly1305. The known-answer tests of this exact `hpke` release
  // cover this combination in base mode.
  assert_eq!(hpke::kem::XWing::KEM_ID, 0x647A);
  assert_eq!(hpke::kdf::HkdfSha256::KDF_ID, 0x0001);
  assert_eq!(hpke::aead::ChaCha20Poly1305::AEAD_ID, 0x0003);
  assert_eq!(SUITE_XWING_SHA256_CHACHA20POLY1305, 1);
  // Header 47 + X-Wing ciphertext 1120 + signature 64 + Poly1305 tag 16.
  assert_eq!(ENVELOPE_OVERHEAD, 47 + 1120 + 64 + 16);
}

#[test]
fn every_kind_round_trips() {
  let group = Group::new(2, 3);
  for kind in KINDS {
    for length in [0, 1, 1000, MAX_PAYLOAD] {
      let payload: Vec<u8> = (0..length)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
      let envelope = sealed(&group, kind, 1, 2, &payload);
      assert_eq!(envelope.len(), ENVELOPE_OVERHEAD + length);
      let statement = open(group.device(2), &group.roster, 2, SESSION, &envelope).unwrap();
      assert_eq!(statement.payload(), payload.as_slice());
      assert_eq!(statement.sender(), 1);
      assert_eq!(statement.kind(), kind);
      assert_eq!(statement.sequence(), 0);
      assert_eq!(statement.scope(), if kind.is_broadcast() { 0 } else { 2 });
    }
  }
  assert_eq!(
    seal(
      group.device(1),
      &group.roster,
      SESSION,
      MessageKind::CeremonyShare,
      1,
      2,
      0,
      vec![0; MAX_PAYLOAD + 1]
    )
    .unwrap_err(),
    EnvelopeError::TooLarge
  );
}

/// Every single byte of an envelope is protected: changing any of them makes
/// it fail to open.
#[test]
fn any_modified_byte_is_rejected() {
  let group = Group::new(2, 3);
  for kind in [MessageKind::CeremonyCommitments, MessageKind::CeremonyShare] {
    let envelope = sealed(&group, kind, 1, 2, &[42; 100]);
    for position in 0..envelope.len() {
      let mut modified = envelope.clone();
      modified[position] ^= 1;
      assert!(
        open(group.device(2), &group.roster, 2, SESSION, &modified).is_err(),
        "byte {position} of a {kind:?} envelope is not protected"
      );
    }
    // Truncated and extended envelopes.
    assert_eq!(
      open(
        group.device(2),
        &group.roster,
        2,
        SESSION,
        &envelope[..ENVELOPE_OVERHEAD - 1]
      )
      .unwrap_err(),
      EnvelopeError::Malformed
    );
    let mut extended = envelope.clone();
    extended.push(0);
    assert!(open(group.device(2), &group.roster, 2, SESSION, &extended).is_err());
  }
}

#[test]
fn only_the_addressed_member_can_open() {
  let group = Group::new(2, 3);
  let envelope = sealed(&group, MessageKind::CeremonyShare, 1, 2, b"for two");

  // Participant 3 sees it is not addressed to it.
  assert_eq!(
    open(group.device(3), &group.roster, 3, SESSION, &envelope).unwrap_err(),
    EnvelopeError::WrongRecipient(2)
  );
  // Participant 3 cannot pretend to be participant 2.
  assert_eq!(
    open(group.device(3), &group.roster, 2, SESSION, &envelope).unwrap_err(),
    EnvelopeError::DeviceNotInRoster(2)
  );
  // Relabelling the header for participant 3 breaks decryption: the content is
  // encrypted to participant 2's key, and the header is authenticated.
  let mut relabelled = envelope.clone();
  relabelled[41..43].copy_from_slice(&3u16.to_le_bytes());
  assert_eq!(
    open(group.device(3), &group.roster, 3, SESSION, &relabelled).unwrap_err(),
    EnvelopeError::DecryptionFailed
  );
  // Another session.
  assert_eq!(
    open(group.device(2), &group.roster, 2, [8; 32], &envelope).unwrap_err(),
    EnvelopeError::WrongSession
  );
}

#[test]
fn statements_from_outside_the_roster_are_rejected() {
  let group = Group::new(2, 3);
  // An outsider builds its own roster in which it is participant 1, signs as
  // participant 1, and encrypts to the real participant 2.
  let outsider = DeviceKeys::generate(&mut OsRng);
  let fake_roster = Roster::new(
    GroupParams::new(2, 3).unwrap(),
    vec![
      outsider.public().clone(),
      group.device(2).public().clone(),
      group.device(3).public().clone(),
    ],
  )
  .unwrap();
  let forged = Statement::sign(
    &outsider,
    &fake_roster,
    SESSION,
    MessageKind::CeremonyCommitments,
    1,
    0,
    0,
    b"forged".to_vec(),
  )
  .unwrap();
  let envelope = seal_statement(&forged, &group.roster, 2).unwrap();
  assert_eq!(
    open(group.device(2), &group.roster, 2, SESSION, &envelope).unwrap_err(),
    EnvelopeError::BadSignature { sender: 1 }
  );
  // Nobody can sign as another member through the API either.
  assert_eq!(
    seal(
      group.device(3),
      &group.roster,
      SESSION,
      MessageKind::CeremonyCommitments,
      1,
      2,
      0,
      vec![]
    )
    .unwrap_err(),
    EnvelopeError::DeviceNotInRoster(1)
  );
}

#[test]
fn unicast_statements_cannot_be_forwarded() {
  let group = Group::new(2, 3);
  let envelope = sealed(&group, MessageKind::CeremonyShare, 1, 2, b"only for two");
  let statement = open(group.device(2), &group.roster, 2, SESSION, &envelope).unwrap();

  // The API refuses to re-encrypt it to anyone but its named recipient.
  assert_eq!(
    seal_statement(&statement, &group.roster, 3).unwrap_err(),
    EnvelopeError::WrongScope
  );
  // Rewriting the scope by hand does not help: the scope is signed.
  let mut bytes = statement.to_bytes();
  bytes[36..38].copy_from_slice(&3u16.to_le_bytes());
  let rescoped = Statement::from_bytes(&bytes).unwrap();
  let forwarded = seal_statement(&rescoped, &group.roster, 3).unwrap();
  assert_eq!(
    open(group.device(3), &group.roster, 3, SESSION, &forwarded).unwrap_err(),
    EnvelopeError::BadSignature { sender: 1 }
  );
}

#[test]
fn broadcast_statements_can_be_forwarded_and_stay_attributed() {
  let group = Group::new(2, 3);
  let envelope = sealed(&group, MessageKind::CeremonyCommitments, 1, 2, b"for all");
  let statement = open(group.device(2), &group.roster, 2, SESSION, &envelope).unwrap();
  let forwarded = seal_statement(&statement, &group.roster, 3).unwrap();
  let received = open(group.device(3), &group.roster, 3, SESSION, &forwarded).unwrap();
  assert_eq!(received, statement);
  assert_eq!(received.sender(), 1);
}

#[test]
fn equivocation_is_proven_and_attributed() {
  let group = Group::new(2, 3);
  // Participant 3 signs two different round-1 statements and sends one to
  // each honest participant.
  let to_one = sealed(&group, MessageKind::CeremonyCommitments, 3, 1, b"version A");
  let to_two = sealed(&group, MessageKind::CeremonyCommitments, 3, 2, b"version B");
  let at_one = open(group.device(1), &group.roster, 1, SESSION, &to_one).unwrap();
  let at_two = open(group.device(2), &group.roster, 2, SESSION, &to_two).unwrap();

  let mut inbox_one = Inbox::new(SESSION);
  assert_eq!(inbox_one.deliver(at_one.clone()).unwrap(), Delivery::New);
  assert_eq!(
    inbox_one.deliver(at_one.clone()).unwrap(),
    Delivery::Duplicate
  );

  // Participant 2 echoes what it received from 3 to participant 1.
  let echoed = seal_statement(&at_two, &group.roster, 1).unwrap();
  let echoed = open(group.device(1), &group.roster, 1, SESSION, &echoed).unwrap();
  let proof = match inbox_one.deliver(echoed) {
    Err(InboxError::Equivocation(proof)) => *proof,
    other => panic!("expected a proof of equivocation, got {other:?}"),
  };
  assert_eq!(proof.verify(&group.roster).unwrap(), 3);

  // Anyone can check the proof from its two serialized statements.
  let (first, second) = proof.statements();
  let rebuilt = EquivocationProof::new(
    Statement::from_bytes(&first.to_bytes()).unwrap(),
    Statement::from_bytes(&second.to_bytes()).unwrap(),
  )
  .unwrap();
  assert_eq!(rebuilt.verify(&group.roster).unwrap(), 3);

  // Not proofs: the same payload twice, or two different slots.
  assert_eq!(
    EquivocationProof::new(at_one.clone(), at_one.clone()).unwrap_err(),
    EnvelopeError::NotEquivocation
  );
  let next = open(
    group.device(1),
    &group.roster,
    1,
    SESSION,
    &seal(
      group.device(3),
      &group.roster,
      SESSION,
      MessageKind::CeremonyConfirmation,
      3,
      1,
      0,
      b"version C".to_vec(),
    )
    .unwrap(),
  )
  .unwrap();
  assert_eq!(
    EquivocationProof::new(at_one.clone(), next).unwrap_err(),
    EnvelopeError::NotEquivocation
  );

  // A proof built from a tampered statement does not verify.
  let mut bytes = second.to_bytes();
  let last = bytes.len() - 65;
  bytes[last] ^= 1;
  let tampered =
    EquivocationProof::new(first.clone(), Statement::from_bytes(&bytes).unwrap()).unwrap();
  assert_eq!(
    tampered.verify(&group.roster).unwrap_err(),
    EnvelopeError::BadSignature { sender: 3 }
  );
}

#[test]
fn statement_encoding_is_strict() {
  let group = Group::new(2, 3);
  let broadcast = open(
    group.device(2),
    &group.roster,
    2,
    SESSION,
    &sealed(&group, MessageKind::CeremonyCommitments, 1, 2, b"abc"),
  )
  .unwrap();
  let unicast = open(
    group.device(2),
    &group.roster,
    2,
    SESSION,
    &sealed(&group, MessageKind::CeremonyShare, 1, 2, b"abc"),
  )
  .unwrap();
  for statement in [&broadcast, &unicast] {
    let bytes = statement.to_bytes();
    assert_eq!(&Statement::from_bytes(&bytes).unwrap(), statement);
    let mut longer = bytes.clone();
    longer.push(0);
    assert_eq!(
      Statement::from_bytes(&longer).unwrap_err(),
      EnvelopeError::Malformed
    );
    assert_eq!(
      Statement::from_bytes(&bytes[..bytes.len() - 1]).unwrap_err(),
      EnvelopeError::Malformed
    );
    let mut version = bytes.clone();
    version[0] = 2;
    assert_eq!(
      Statement::from_bytes(&version).unwrap_err(),
      EnvelopeError::Malformed
    );
  }
  // A broadcast kind must have scope 0, a unicast kind must not.
  let mut scoped = broadcast.to_bytes();
  scoped[36] = 2;
  assert_eq!(
    Statement::from_bytes(&scoped).unwrap_err(),
    EnvelopeError::WrongScope
  );
  let mut unscoped = unicast.to_bytes();
  unscoped[36..38].copy_from_slice(&[0, 0]);
  assert_eq!(
    Statement::from_bytes(&unscoped).unwrap_err(),
    EnvelopeError::WrongScope
  );
}

/// A relay reads where an envelope goes without opening it; the route is what
/// the sender wrote, and garbage is refused.
#[test]
fn routes_are_readable_without_opening() {
  let group = Group::new(2, 3);
  let envelope = seal(
    group.device(1),
    &group.roster,
    group.session,
    MessageKind::CeremonyShare,
    1,
    3,
    0,
    b"share".to_vec(),
  )
  .unwrap();
  let read = route(&envelope).unwrap();
  assert_eq!(read.session, group.session);
  assert_eq!(read.kind, MessageKind::CeremonyShare);
  assert_eq!((read.sender, read.recipient, read.sequence), (1, 3, 0));
  assert_eq!(
    route(&envelope[..envelope.len() / 2]),
    Err(EnvelopeError::Malformed)
  );
  let mut wrong_magic = envelope.clone();
  wrong_magic[0] ^= 1;
  assert_eq!(route(&wrong_magic), Err(EnvelopeError::Malformed));
}

/// One statement per (session, kind, sender, scope): a sender cannot use the
/// sequence number to send a second, different statement without it being
/// equivocation, or to fill a recipient's inbox (review finding R-06).
#[test]
fn the_sequence_is_always_zero() {
  let group = Group::new(2, 3);
  let attempt = seal(
    group.device(1),
    &group.roster,
    group.session,
    MessageKind::SigningPreprocess,
    1,
    2,
    1,
    b"second".to_vec(),
  );
  assert_eq!(attempt, Err(EnvelopeError::Malformed));
  let mut envelope = seal(
    group.device(1),
    &group.roster,
    group.session,
    MessageKind::SigningPreprocess,
    1,
    2,
    0,
    b"first".to_vec(),
  )
  .unwrap();
  // Sequence field of the header (bytes 43..47), rewritten in transit.
  envelope[43] = 1;
  assert_eq!(
    open(group.device(2), &group.roster, 2, group.session, &envelope).unwrap_err(),
    EnvelopeError::Malformed
  );
}
