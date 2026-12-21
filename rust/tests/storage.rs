//! Secrets at rest: records open only with their key and kind, every byte is
//! protected, and loaded keys are checked against their group.

mod common;

use rand_core::OsRng;
use zeroize::Zeroizing;

use monero_multisig_core::{
  envelope::{open, seal as seal_envelope, MessageKind},
  storage::{
    load_device_keys, load_group_keys, open as open_record, seal, store_device_keys,
    store_group_keys, RecordKind, StorageError, WrappingKey,
  },
};

use common::*;

#[test]
fn device_keys_survive_storage() {
  let group = Group::new(2, 3);
  let wrapping = WrappingKey::generate(&mut OsRng);
  let record = store_device_keys(&wrapping, group.device(2), &mut OsRng).unwrap();
  let restored = load_device_keys(&wrapping, &record).unwrap();
  assert_eq!(restored.public(), group.device(2).public());

  // The restored device opens what was sealed to the original, and signs as
  // the original.
  let to_two = seal_envelope(
    group.device(1),
    &group.roster,
    group.session,
    MessageKind::CeremonyShare,
    1,
    2,
    0,
    b"for two".to_vec(),
  )
  .unwrap();
  assert_eq!(
    open(&restored, &group.roster, 2, group.session, &to_two)
      .unwrap()
      .payload(),
    b"for two"
  );
  let from_restored = seal_envelope(
    &restored,
    &group.roster,
    group.session,
    MessageKind::CeremonyShare,
    2,
    3,
    0,
    b"from two".to_vec(),
  )
  .unwrap();
  assert!(open(
    group.device(3),
    &group.roster,
    3,
    group.session,
    &from_restored
  )
  .is_ok());
}

#[test]
fn group_keys_survive_storage() {
  let group = Group::new(3, 5);
  let keys = run_group(&group);
  let wrapping = WrappingKey::generate(&mut OsRng);
  for member in &keys {
    let restored = load_group_keys(
      &wrapping,
      &store_group_keys(&wrapping, member, &mut OsRng).unwrap(),
    )
    .unwrap();
    assert_eq!(restored.participant(), member.participant());
    assert_eq!(restored.descriptor(), member.descriptor());
    assert_eq!(*restored.view_key(), *member.view_key());
    assert_eq!(
      restored.threshold_keys().serialize(),
      member.threshold_keys().serialize()
    );
  }
}

#[test]
fn records_need_their_key_and_kind() {
  let group = Group::new(2, 3);
  let keys = run_group(&group);
  let wrapping = WrappingKey::generate(&mut OsRng);
  let record = store_group_keys(&wrapping, &keys[0], &mut OsRng).unwrap();

  let other = WrappingKey::generate(&mut OsRng);
  assert_eq!(
    load_group_keys(&other, &record).unwrap_err(),
    StorageError::DecryptionFailed
  );
  assert_eq!(
    load_device_keys(&wrapping, &record).unwrap_err(),
    StorageError::Malformed
  );
  // Relabelling the kind breaks the authentication.
  let mut relabelled = record.clone();
  relabelled[5] = 3;
  assert_eq!(
    open_record(&wrapping, RecordKind::WalletState, &relabelled).unwrap_err(),
    StorageError::DecryptionFailed
  );
  // Every byte is protected.
  for position in 0..record.len() {
    let mut modified = record.clone();
    modified[position] ^= 1;
    assert!(
      load_group_keys(&wrapping, &modified).is_err(),
      "byte {position} is not protected"
    );
  }
  assert!(load_group_keys(&wrapping, &record[..record.len() - 1]).is_err());
  let mut longer = record.clone();
  longer.push(0);
  assert!(load_group_keys(&wrapping, &longer).is_err());
  // Two seals of the same keys differ (random nonce) and both open.
  let again = store_group_keys(&wrapping, &keys[0], &mut OsRng).unwrap();
  assert_ne!(again, record);
  assert!(load_group_keys(&wrapping, &again).is_ok());
}

/// A record encrypted under the right key but holding keys that do not match
/// their group is refused: a wrong view key, or another member's share.
#[test]
fn inconsistent_keys_are_refused() {
  let group = Group::new(2, 3);
  let keys = run_group(&group);
  let wrapping = WrappingKey::generate(&mut OsRng);
  let plaintext = open_record(
    &wrapping,
    RecordKind::GroupKeys,
    &store_group_keys(&wrapping, &keys[0], &mut OsRng).unwrap(),
  )
  .unwrap();

  // Layout: version (1) ‖ participant (2) ‖ share length (8) ‖ share ‖
  // view key (32) ‖ descriptor.
  let share_len = keys[0].threshold_keys().serialize().len();
  let view_at = 1 + 2 + 8 + share_len;
  let mut wrong_view = plaintext.clone();
  wrong_view[view_at] ^= 1;
  let sealed = seal(&wrapping, RecordKind::GroupKeys, &wrong_view, &mut OsRng).unwrap();
  assert!(matches!(
    load_group_keys(&wrapping, &sealed).unwrap_err(),
    StorageError::InvalidContent(_)
  ));

  // Member 2's share inside member 1's record (participant index changed to
  // match): the share no longer belongs to that descriptor slot.
  let other = open_record(
    &wrapping,
    RecordKind::GroupKeys,
    &store_group_keys(&wrapping, &keys[1], &mut OsRng).unwrap(),
  )
  .unwrap();
  let mut spliced = Zeroizing::new(Vec::new());
  spliced.extend_from_slice(&other[..view_at]);
  spliced.extend_from_slice(&plaintext[view_at..]);
  // Same group: the splice is consistent only if the share matches index 2.
  let sealed = seal(&wrapping, RecordKind::GroupKeys, &spliced, &mut OsRng).unwrap();
  let loaded = load_group_keys(&wrapping, &sealed).unwrap();
  assert_eq!(
    loaded.participant(),
    2,
    "a consistent record of member 2 loads as member 2"
  );
  // Now claim index 1 with member 2's share.
  spliced[1..3].copy_from_slice(&1u16.to_le_bytes());
  let sealed = seal(&wrapping, RecordKind::GroupKeys, &spliced, &mut OsRng).unwrap();
  assert!(matches!(
    load_group_keys(&wrapping, &sealed).unwrap_err(),
    StorageError::InvalidContent(_)
  ));
  // Keys of another group under this group's descriptor.
  let foreign = run(2, 3);
  let foreign_plain = open_record(
    &wrapping,
    RecordKind::GroupKeys,
    &store_group_keys(&wrapping, &foreign[0], &mut OsRng).unwrap(),
  )
  .unwrap();
  let foreign_view_at = 1 + 2 + 8 + foreign[0].threshold_keys().serialize().len();
  let mut mixed = Zeroizing::new(Vec::new());
  mixed.extend_from_slice(&foreign_plain[..foreign_view_at]);
  mixed.extend_from_slice(&plaintext[view_at..]);
  let sealed = seal(&wrapping, RecordKind::GroupKeys, &mixed, &mut OsRng).unwrap();
  assert!(matches!(
    load_group_keys(&wrapping, &sealed).unwrap_err(),
    StorageError::InvalidContent(_)
  ));
}
