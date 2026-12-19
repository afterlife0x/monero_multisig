use crate::{CeremonyError, GroupParams, MemberKeys};

/// The pinned keys of every group member, in participant order.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Roster(Vec<MemberKeys>);

impl Roster {
  /// `members[i - 1]` are the keys of participant `i`.
  ///
  /// # Errors
  ///
  /// [`CeremonyError::InvalidRoster`] unless there are exactly `n` members and
  /// no identity key or encryption key appears twice.
  pub fn new(params: GroupParams, members: Vec<MemberKeys>) -> Result<Roster, CeremonyError> {
    if members.len() != usize::from(params.participants()) {
      return Err(CeremonyError::InvalidRoster(
        "exactly one member per participant is required",
      ));
    }
    for (position, member) in members.iter().enumerate() {
      for other in &members[(position + 1)..] {
        if member.identity() == other.identity() {
          return Err(CeremonyError::InvalidRoster(
            "an identity key appears twice",
          ));
        }
        if member.encryption() == other.encryption() {
          return Err(CeremonyError::InvalidRoster(
            "an encryption key appears twice",
          ));
        }
      }
    }
    Ok(Roster(members))
  }

  /// The keys of participant `index`, if it exists.
  #[must_use]
  pub fn member(&self, index: u16) -> Option<&MemberKeys> {
    usize::from(index)
      .checked_sub(1)
      .and_then(|position| self.0.get(position))
  }

  /// Every member, in participant order.
  #[must_use]
  pub fn members(&self) -> &[MemberKeys] {
    &self.0
  }
}
