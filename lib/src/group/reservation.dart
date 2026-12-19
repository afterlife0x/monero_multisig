/// Host callbacks used before any signing round can leave the device.
final class SigningPersistence {
  const SigningPersistence({required this.save, required this.checkActive});

  /// Complete only after the sealed wallet has been committed to storage.
  final Future<void> Function() save;

  /// Throw when the operation is no longer authorized, e.g. after app lock.
  final void Function() checkActive;
}

/// One approval attempt. A previous attempt may already be publishable.
final class SigningReservation {
  SigningReservation(this.persistence,
      {required this.alreadyPending, required this.release});

  final SigningPersistence? persistence;
  final bool alreadyPending;
  final Future<bool> Function() release;
  bool _saved = false;
  bool _retained = false;
  bool _finished = false;

  /// The native wallet has reserved the inputs. Persist before returning
  /// even the first preprocess message to the transport.
  Future<void> checkpoint() async {
    persistence?.checkActive();
    await persistence?.save();
    _saved = true;
    persistence?.checkActive();
  }

  /// Call immediately before handing the first share to the transport.
  void retain() {
    if (!_saved || _finished) throw StateError('Reservation is not active');
    persistence?.checkActive();
    _retained = true;
  }

  bool get retained => _retained;

  /// Only undo a reservation first created by this attempt. If the original
  /// write failed, never overwrite a possibly newer state with a rollback.
  Future<void> rollback() async {
    if (_finished || _retained || alreadyPending) return;
    _finished = true;
    if (await release() && _saved) await persistence?.save();
  }
}
