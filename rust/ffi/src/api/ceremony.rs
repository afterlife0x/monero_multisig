//! Group creation (`docs/multisig.md` §4) as one handle that advances step by
//! step.
//!
//! Round-2 messages carry each member's view-key contribution in the clear,
//! and together those contributions are the group's private view key. So the
//! handle seals them to their recipients and opens the incoming ones itself:
//! Dart only ever sees the encrypted envelopes.
//! A step called out of order is refused with `WrongState` and changes
//! nothing. Any other error drops the ceremony, and every later step fails
//! with `WrongState`: a ceremony never continues past a failure.

use flutter_rust_bridge::frb;
use rand_core::OsRng;

use std::collections::BTreeMap;

use zeroize::Zeroize;

use monero_multisig_core::{
  ceremony::{self, AwaitingCommitments, AwaitingConfirmations, AwaitingShares, GroupKeys},
  envelope::{self, Inbox, MessageKind},
  CeremonyError, IdentitySignature, Roster,
};

use super::{
  array,
  device::{DeviceKeysHandle, RosterHandle},
  error::MultisigError,
  to_map, IndexedBytes,
};

/// A new random 32-byte session identifier, chosen by the coordinator.
#[frb(sync)]
pub fn new_session_id() -> Vec<u8> {
  ceremony::new_session_id(&mut OsRng).to_vec()
}

enum Stage {
  Commitments(AwaitingCommitments),
  Shares(AwaitingShares),
  Confirmations(AwaitingConfirmations),
}

/// One member's side of a ceremony.
#[frb(opaque)]
pub struct DkgSession {
  stage: Option<Stage>,
  round1: Vec<u8>,
  roster: Roster,
  me: u16,
  session: [u8; 32],
  /// Shares received one by one with [`DkgSession::add_share`], by sender.
  /// They carry view-key contributions: wiped on drop.
  shares: BTreeMap<u16, Vec<u8>>,
  share_inbox: Inbox,
}

impl Drop for DkgSession {
  fn drop(&mut self) {
    self.shares.values_mut().for_each(Zeroize::zeroize);
  }
}

impl DkgSession {
  /// Starts the ceremony as participant `me`. Broadcast
  /// [`DkgSession::round1`] to the others.
  pub fn start(
    roster: &RosterHandle,
    me: u16,
    session_id: Vec<u8>,
    device: &DeviceKeysHandle,
  ) -> Result<DkgSession, MultisigError> {
    let session = array(&session_id, "session id")?;
    let (state, round1) = ceremony::start(
      roster.params,
      roster.roster.clone(),
      me,
      session,
      &device.0,
      &mut OsRng,
    )?;
    Ok(DkgSession {
      stage: Some(Stage::Commitments(state)),
      round1,
      roster: roster.roster.clone(),
      me,
      session,
      shares: BTreeMap::new(),
      share_inbox: Inbox::new(session),
    })
  }

  /// This member's round-1 broadcast.
  #[frb(sync)]
  pub fn round1(&self) -> Vec<u8> {
    self.round1.clone()
  }

  /// Takes every other member's round-1 message and returns one sealed
  /// round-2 envelope per recipient (`index` is the recipient). Deliver each
  /// to its recipient as is.
  pub fn receive_commitments(
    &mut self,
    messages: Vec<IndexedBytes>,
    device: &DeviceKeysHandle,
  ) -> Result<Vec<IndexedBytes>, MultisigError> {
    let state = match self.stage.take() {
      Some(Stage::Commitments(state)) => state,
      // A step called out of order leaves the ceremony as it was.
      other => {
        self.stage = other;
        return Err(MultisigError::wrong_state());
      }
    };
    let (next, mut out) = state.receive_commitments(to_map(messages)?, &mut OsRng)?;
    let sealed = out
      .iter()
      .map(|(&recipient, message)| {
        envelope::seal(
          &device.0,
          &self.roster,
          self.session,
          MessageKind::CeremonyShare,
          self.me,
          recipient,
          0,
          message.clone(),
        )
        .map(|bytes| IndexedBytes {
          index: recipient,
          bytes,
        })
      })
      .collect::<Result<Vec<_>, _>>();
    out.values_mut().for_each(Zeroize::zeroize);
    // The ceremony only advances once every share is sealed.
    let sealed = sealed?;
    self.stage = Some(Stage::Shares(next));
    Ok(sealed)
  }

  /// Takes the round-2 envelopes addressed to this member, as received, and
  /// returns this member's 64-byte confirmation signature, to broadcast.
  ///
  /// Envelopes are opened before the ceremony advances: one that does not
  /// open, or is not a share for this member in this session, is refused
  /// without consuming the ceremony, so the caller can drop it and retry. An
  /// identical copy of a share is ignored; two different shares from one
  /// sender are refused as equivocation, with the proof.
  pub fn receive_shares(
    &mut self,
    envelopes: Vec<Vec<u8>>,
    device: &DeviceKeysHandle,
  ) -> Result<Vec<u8>, MultisigError> {
    if !matches!(self.stage, Some(Stage::Shares(_))) {
      return Err(MultisigError::wrong_state());
    }
    let mut shares = BTreeMap::new();
    let result = self
      .open_shares(&envelopes, device, &mut shares)
      .and_then(|()| self.advance_with_shares(&shares, device));
    // Wiped on every path, success or failure.
    shares.values_mut().for_each(Zeroize::zeroize);
    result
  }

  /// Opens one round-2 envelope addressed to this member, as it arrives, and
  /// keeps its share for [`DkgSession::confirm`]. Returns the sender.
  ///
  /// Shares may arrive before this member processed round 1. An envelope
  /// that does not open is refused without consuming the ceremony and names
  /// nobody. An identical copy is ignored. A different second share from one
  /// sender is proven equivocation and ends the ceremony.
  pub fn add_share(
    &mut self,
    envelope: Vec<u8>,
    device: &DeviceKeysHandle,
  ) -> Result<u16, MultisigError> {
    if !matches!(self.stage, Some(Stage::Commitments(_) | Stage::Shares(_))) {
      return Err(MultisigError::wrong_state());
    }
    let statement = envelope::open(&device.0, &self.roster, self.me, self.session, &envelope)?;
    if statement.kind() != MessageKind::CeremonyShare {
      return Err(MultisigError::bad_input("not a ceremony share"));
    }
    let (sender, payload) = (statement.sender(), statement.payload().to_vec());
    if let Err(error) = self.share_inbox.deliver(statement) {
      self.stage = None;
      return Err(error.into());
    }
    if let Some(mut replaced) = self.shares.insert(sender, payload) {
      replaced.zeroize();
    }
    Ok(sender)
  }

  /// Whether a share from every other member arrived.
  #[frb(sync)]
  pub fn has_all_shares(&self) -> bool {
    self.shares.len() + 1 == self.roster.members().len()
  }

  /// Uses the shares from [`DkgSession::add_share`] and returns this member's
  /// 64-byte confirmation signature, to broadcast. Refused without consuming
  /// the ceremony until round 1 was processed and every share arrived.
  pub fn confirm(&mut self, device: &DeviceKeysHandle) -> Result<Vec<u8>, MultisigError> {
    if !matches!(self.stage, Some(Stage::Shares(_))) || !self.has_all_shares() {
      return Err(MultisigError::wrong_state());
    }
    let mut shares = std::mem::take(&mut self.shares);
    let result = self.advance_with_shares(&shares, device);
    shares.values_mut().for_each(Zeroize::zeroize);
    result
  }

  fn open_shares(
    &self,
    envelopes: &[Vec<u8>],
    device: &DeviceKeysHandle,
    shares: &mut BTreeMap<u16, Vec<u8>>,
  ) -> Result<(), MultisigError> {
    let mut inbox = Inbox::new(self.session);
    for bytes in envelopes {
      let statement = envelope::open(&device.0, &self.roster, self.me, self.session, bytes)?;
      if statement.kind() != MessageKind::CeremonyShare {
        return Err(MultisigError::bad_input("not a ceremony share"));
      }
      let (sender, payload) = (statement.sender(), statement.payload().to_vec());
      // Refuses a different second share from one sender, with the proof.
      inbox.deliver(statement)?;
      if let Some(mut replaced) = shares.insert(sender, payload) {
        replaced.zeroize();
      }
    }
    Ok(())
  }

  fn advance_with_shares(
    &mut self,
    shares: &BTreeMap<u16, Vec<u8>>,
    device: &DeviceKeysHandle,
  ) -> Result<Vec<u8>, MultisigError> {
    let state = match self.stage.take() {
      Some(Stage::Shares(state)) => state,
      // A step called out of order leaves the ceremony as it was.
      other => {
        self.stage = other;
        return Err(MultisigError::wrong_state());
      }
    };
    let (next, confirmation) = state.receive_shares(shares, &device.0, &mut OsRng)?;
    self.stage = Some(Stage::Confirmations(next));
    Ok(confirmation.to_bytes().to_vec())
  }

  /// The transcript hash every member must have signed, once shares were
  /// received.
  #[frb(sync)]
  pub fn transcript_hash(&self) -> Result<Vec<u8>, MultisigError> {
    match &self.stage {
      Some(Stage::Confirmations(state)) => Ok(state.transcript_hash().to_vec()),
      _ => Err(MultisigError::wrong_state()),
    }
  }

  /// Checks every other member's confirmation and returns the group keys.
  pub fn complete(
    &mut self,
    confirmations: Vec<IndexedBytes>,
  ) -> Result<GroupKeysHandle, MultisigError> {
    let state = match self.stage.take() {
      Some(Stage::Confirmations(state)) => state,
      // A step called out of order leaves the ceremony as it was.
      other => {
        self.stage = other;
        return Err(MultisigError::wrong_state());
      }
    };
    // A confirmation of the wrong size is its sender's fault, as in the core.
    let confirmations = to_map(confirmations)?
      .into_iter()
      .map(|(index, bytes)| {
        let bytes: [u8; 64] = bytes
          .try_into()
          .map_err(|_| MultisigError::from(CeremonyError::Malformed { participant: index }))?;
        Ok((index, IdentitySignature::from_bytes(&bytes)))
      })
      .collect::<Result<_, MultisigError>>()?;
    Ok(GroupKeysHandle(state.complete(&confirmations)?))
  }

  /// Drops the ceremony state.
  #[frb(sync)]
  pub fn abort(&mut self) {
    self.stage = None;
  }
}

/// A member's key share, the group's private view key and its descriptor.
#[frb(opaque)]
pub struct GroupKeysHandle(pub(crate) GroupKeys);

/// The public description of a group, identical on every member.
pub struct GroupInfo {
  /// Signatures required.
  pub threshold: u16,
  /// Members.
  pub participants: u16,
  /// This member's index.
  pub participant: u16,
  /// The group's public spend key.
  pub group_key: Vec<u8>,
  /// The group's public view key.
  pub view_key: Vec<u8>,
  /// The hash every member confirmed; compare it out of band.
  pub transcript_hash: Vec<u8>,
}

impl GroupKeysHandle {
  /// This member's commit to the finished group (64 bytes): send it to every
  /// other member once the ceremony completed. See [`GroupKeysHandle::verify_commit`].
  pub fn commit(&self, device: &DeviceKeysHandle) -> Result<Vec<u8>, MultisigError> {
    Ok(self.0.commit(&device.0)?.to_bytes().to_vec())
  }

  /// Whether `signature` is member `index`'s commit to this group. Holding
  /// every other member's commit proves every member holds its keys: only
  /// then may the group's address be shown and funds received.
  #[frb(sync)]
  pub fn verify_commit(&self, index: u16, signature: Vec<u8>) -> bool {
    let Ok(bytes) = <[u8; 64]>::try_from(signature.as_slice()) else {
      return false;
    };
    self.0.verify_commit(
      index,
      &monero_multisig_core::IdentitySignature::from_bytes(&bytes),
    )
  }

  /// The group's public description.
  #[frb(sync)]
  pub fn info(&self) -> GroupInfo {
    let descriptor = self.0.descriptor();
    let params = descriptor.params();
    GroupInfo {
      threshold: params.threshold(),
      participants: params.participants(),
      participant: self.0.participant(),
      group_key: descriptor.group_key().to_vec(),
      view_key: descriptor.view_key().to_vec(),
      transcript_hash: descriptor.transcript_hash().to_vec(),
    }
  }

  /// The group's roster.
  #[frb(sync)]
  pub fn roster(&self) -> RosterHandle {
    let descriptor = self.0.descriptor();
    RosterHandle {
      params: descriptor.params(),
      roster: descriptor.roster().clone(),
    }
  }
}
