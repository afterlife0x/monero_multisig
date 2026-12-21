//! A member's backup file: it restores the same member, only with the right
//! passphrase, never another member's keys, and every byte is protected.

mod common;

use rand_core::OsRng;

use monero_multisig_core::{
  backup::{export, import, is_backup, MIN_PASSPHRASE_CHARS},
  storage::StorageError,
};

use common::*;

const PASSPHRASE: &str = "orange kettle 42 river";

#[test]
fn a_backup_restores_the_same_member() {
  let group = Group::new(2, 3);
  let keys = run_group(&group);
  let member = &keys[1];
  let device = group.device(member.participant());
  let file = export(
    device,
    member,
    b"{\"name\":\"Family\"}",
    PASSPHRASE,
    &mut OsRng,
  )
  .unwrap();
  assert!(is_backup(&file));

  let restored = import(&file, PASSPHRASE).unwrap();
  assert_eq!(restored.device.public(), device.public());
  assert_eq!(restored.keys.participant(), member.participant());
  assert_eq!(restored.keys.descriptor(), member.descriptor());
  assert_eq!(restored.details, b"{\"name\":\"Family\"}");
  // The restored keys still commit as this member, as another member checks.
  let commit = restored.keys.commit(&restored.device).unwrap();
  assert!(keys[0].verify_commit(member.participant(), &commit));
}

#[test]
fn only_the_passphrase_opens_it() {
  let group = Group::new(2, 2);
  let keys = run_group(&group);
  let file = export(group.device(1), &keys[0], b"", PASSPHRASE, &mut OsRng).unwrap();
  assert_eq!(
    import(&file, "orange kettle 42 rivet").unwrap_err(),
    StorageError::DecryptionFailed
  );
  // Two exports of the same keys share nothing: new salt and nonce.
  let again = export(group.device(1), &keys[0], b"", PASSPHRASE, &mut OsRng).unwrap();
  assert_ne!(file, again);
}

#[test]
fn every_byte_is_protected() {
  let group = Group::new(2, 2);
  let keys = run_group(&group);
  let file = export(
    group.device(2),
    &keys[1],
    b"details",
    PASSPHRASE,
    &mut OsRng,
  )
  .unwrap();
  // The header (magic, version, salt, iterations, nonce) and a sample of the
  // ciphertext: each change is refused. A changed iteration count may also
  // be refused as out of range.
  let positions: Vec<usize> = (0..69).chain((69..file.len()).step_by(97)).collect();
  for position in positions {
    let mut changed = file.clone();
    changed[position] ^= 0x01;
    assert!(import(&changed, PASSPHRASE).is_err(), "byte {position}");
  }
  assert!(import(&file[..file.len() - 1], PASSPHRASE).is_err());
  let mut longer = file.clone();
  longer.push(0);
  assert!(import(&longer, PASSPHRASE).is_err());
}

#[test]
fn another_members_device_is_refused() {
  let group = Group::new(2, 3);
  let keys = run_group(&group);
  assert!(matches!(
    export(group.device(1), &keys[2], b"", PASSPHRASE, &mut OsRng),
    Err(StorageError::InvalidContent(_))
  ));
}

#[test]
fn short_passphrases_and_other_files_are_refused() {
  let group = Group::new(2, 2);
  let keys = run_group(&group);
  let short: String = "x".repeat(MIN_PASSPHRASE_CHARS - 1);
  assert!(matches!(
    export(group.device(1), &keys[0], b"", &short, &mut OsRng),
    Err(StorageError::InvalidContent(_))
  ));
  // Twelve characters, whatever their byte length.
  let twelve: String = "ñ".repeat(MIN_PASSPHRASE_CHARS);
  let file = export(group.device(1), &keys[0], b"", &twelve, &mut OsRng).unwrap();
  assert!(import(&file, &twelve).is_ok());
  assert!(!is_backup(b"CKMV not a backup"));
  assert_eq!(
    import(
      b"not a backup file at all, just some bytes.........................................",
      PASSPHRASE
    )
    .unwrap_err(),
    StorageError::Malformed
  );
}
