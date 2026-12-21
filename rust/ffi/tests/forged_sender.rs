//! An envelope whose signature does not verify must not be blamed on the
//! sender its header claims: anyone can encrypt to a member, so the header
//! proves nothing. Built here because Dart cannot forge one.

use rand_core::{OsRng, RngCore};

use monero_multisig_core::{
  envelope::{seal_statement, MessageKind, Statement},
  storage::{store_device_keys, WrappingKey},
  DeviceKeys,
};
use monero_multisig_ffi::api::{
  device::RosterHandle,
  envelope::InboxHandle,
  error::ErrorKind,
  storage::{open_device_keys, WrappingKeyHandle},
};

#[test]
fn a_forged_signature_names_nobody() {
  let devices: Vec<DeviceKeys> = (0..3).map(|_| DeviceKeys::generate(&mut OsRng)).collect();
  let members = devices.iter().map(|d| d.public().to_bytes()).collect();
  let roster = RosterHandle::new(2, members).unwrap();
  let core_roster = monero_multisig_core::Roster::new(
    monero_multisig_core::GroupParams::new(2, 3).unwrap(),
    devices.iter().map(|d| d.public().clone()).collect(),
  )
  .unwrap();
  let mut session = [0u8; 32];
  OsRng.fill_bytes(&mut session);

  // Member 3 signs a statement to member 2; its signature is then altered
  // and the result encrypted to member 2, as anyone could.
  let statement = Statement::sign(
    &devices[2],
    &core_roster,
    session,
    MessageKind::SigningProposal,
    3,
    2,
    0,
    b"proposal".to_vec(),
  )
  .unwrap();
  let mut bytes = statement.to_bytes();
  let last = bytes.len() - 1;
  bytes[last] ^= 1;
  let forged = Statement::from_bytes(&bytes).unwrap();
  let envelope = seal_statement(&forged, &core_roster, 2).unwrap();

  // Member 2's device, through the bridge.
  let mut key = [0u8; 32];
  OsRng.fill_bytes(&mut key);
  let record = store_device_keys(
    &WrappingKey::from_bytes(key.into()),
    &devices[1],
    &mut OsRng,
  )
  .unwrap();
  let wrapping = WrappingKeyHandle::new(key.to_vec()).unwrap();
  let two = open_device_keys(&wrapping, record).unwrap();

  let mut inbox = InboxHandle::new(session.to_vec()).unwrap();
  let Err(error) = inbox.receive(&two, &roster, 2, envelope) else {
    panic!("a forged signature was accepted");
  };
  assert_eq!(error.kind, ErrorKind::Envelope);
  assert!(error.message.contains("signature"), "{}", error.message);
  assert_eq!(error.participant, None);
}
