use dkg::{Participant, ThresholdParams};

use crate::CeremonyError;

/// Smallest accepted threshold. With `t = 1` any single member could spend
/// alone, which is not multisig.
pub const MIN_THRESHOLD: u16 = 2;

/// Largest accepted group size.
///
/// The libraries accept up to `u16::MAX` participants. This limit matches
/// `MULTISIG_MAX_SIGNERS` (16) of Monero's reference wallet
/// (`src/cryptonote_config.h`). Raise it only after measuring ceremony and
/// signing cost on the oldest supported device (`docs/multisig.md` §8).
pub const MAX_PARTICIPANTS: u16 = 16;

/// The `t`-of-`n` parameters of a group.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct GroupParams {
  t: u16,
  n: u16,
}

impl GroupParams {
  /// Accepts `MIN_THRESHOLD <= t <= n <= MAX_PARTICIPANTS`.
  ///
  /// # Errors
  ///
  /// [`CeremonyError::InvalidParameters`] outside those limits.
  pub fn new(t: u16, n: u16) -> Result<GroupParams, CeremonyError> {
    if t < MIN_THRESHOLD {
      return Err(CeremonyError::InvalidParameters(
        "the threshold must be at least 2",
      ));
    }
    if t > n {
      return Err(CeremonyError::InvalidParameters(
        "the threshold exceeds the group size",
      ));
    }
    if n > MAX_PARTICIPANTS {
      return Err(CeremonyError::InvalidParameters(
        "the group is larger than the supported maximum",
      ));
    }
    Ok(GroupParams { t, n })
  }

  /// Members needed to sign (`t`).
  #[must_use]
  pub fn threshold(self) -> u16 {
    self.t
  }

  /// Members in the group (`n`).
  #[must_use]
  pub fn participants(self) -> u16 {
    self.n
  }

  /// Every participant index, `1..=n`.
  pub fn indexes(self) -> impl Iterator<Item = u16> {
    1..=self.n
  }

  /// The library participant for `index`, which must be in `1..=n`.
  pub(crate) fn participant(self, index: u16) -> Result<Participant, CeremonyError> {
    if index == 0 || index > self.n {
      return Err(CeremonyError::UnknownParticipant(index));
    }
    Participant::new(index).ok_or(CeremonyError::UnknownParticipant(index))
  }

  /// The library parameters as seen by participant `me`.
  pub(crate) fn threshold_params(self, me: Participant) -> Result<ThresholdParams, CeremonyError> {
    ThresholdParams::new(self.t, self.n, me).map_err(|e| CeremonyError::Library(e.to_string()))
  }
}
