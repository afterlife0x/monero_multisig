part of '../monero_multisig.dart';

/// Encrypted records and public commit signatures. Save all fields atomically.
/// The host associates a network, restore height and display name separately.
final class MemberRecord {
  MemberRecord(
      {required Uint8List device,
      required Uint8List group,
      required Map<int, Uint8List> commits})
      : device = _snapshot(device),
        group = _snapshot(group),
        commits = Map.unmodifiable(
            {for (final e in commits.entries) e.key: _snapshot(e.value)});
  final Uint8List device;
  final Uint8List group;
  final Map<int, Uint8List> commits;
}

Uint8List _snapshot(Uint8List bytes) =>
    Uint8List.fromList(bytes).asUnmodifiableView();

/// Compare the complete fingerprint and membership with all participants.
typedef GroupDescription = ({
  int threshold,
  int participants,
  int member,
  List<int> fingerprint,
  bool complete
});

/// Persist before returning. A second call updates the original record.
typedef SaveMember = Future<void> Function(
    MemberRecord record, GroupDescription group);

/// The exchange stopped after key creation. Retain the last saved record.
final class IncompleteGroup implements Exception {
  const IncompleteGroup(this.record);
  final MemberRecord record;
}

/// One unlocked wrapping key. Host authentication must precede access.
final class MultisigVault {
  MultisigVault._(this._key) {
    MoneroMultisig._vaults++;
  }

  void _dispose() {
    _key.dispose();
    MoneroMultisig._vaults--;
  }

  /// Takes the one-use token deposited by a native key provider.
  factory MultisigVault.claim(int token) {
    MoneroMultisig._checkRunning();
    return MultisigVault._(WrappingKeyHandle.claim(token: token));
  }

  /// For hosts without a native provider. The supplied key crosses Dart and
  /// bridge memory. The caller retains responsibility for its own buffer.
  factory MultisigVault.fromKey(Uint8List key) {
    MoneroMultisig._checkRunning();
    if (key.length != 32)
      throw ArgumentError('Expected a 32-byte wrapping key');
    return MultisigVault._(WrappingKeyHandle(key: key));
  }

  final WrappingKeyHandle _key;
  bool _closed = false, _busy = false;

  Future<T> _run<T>(Future<T> Function() action) async {
    if (_closed || _busy) throw StateError('Vault closed or busy');
    _busy = true;
    try {
      return await action();
    } finally {
      _busy = false;
      if (_closed) _dispose();
    }
  }

  /// Refuse new work immediately. The current operation can finish persisting
  /// its result before the native key is released. Close transports separately.
  void close() {
    if (_closed) return;
    _closed = true;
    if (!_busy) _dispose();
  }

  /// Start as participant 1 with authenticated links in participant order.
  Future<MemberRecord> create(
      {required int threshold,
      required List<GroupLink> links,
      required SaveMember save}) {
    final peers = List<GroupLink>.unmodifiable(links);
    if (threshold < 2 || threshold > peers.length + 1 || peers.length > 15) {
      return Future.error(
          ArgumentError('Expected 2 <= threshold <= members <= 16'));
    }
    return _ceremony(
        save,
        (device, staged, committed) => coordinateCeremony(
            device: device,
            threshold: threshold,
            links: peers,
            onKeys: staged,
            onCommitted: committed));
  }

  /// Join after explicitly approving the proposed threshold and group size.
  Future<MemberRecord> join(
          {required GroupLink link,
          required SaveMember save,
          required Future<bool> Function(int threshold, int participants)
              accept}) =>
      _ceremony(
          save,
          (device, staged, committed) => joinCeremony(
              device: device,
              link: link,
              accept: (setup) => accept(setup.threshold, setup.members.length),
              onKeys: staged,
              onCommitted: committed));

  Future<MemberRecord> _ceremony(
          SaveMember save,
          Future<GroupKeysHandle> Function(
                  DeviceKeysHandle,
                  Future<void> Function(GroupKeysHandle),
                  Future<void> Function(Map<int, Uint8List>))
              run) =>
      _run(() async {
        final device = await DeviceKeysHandle.generate();
        GroupKeysHandle? keys;
        MemberRecord? record;
        Object? persistenceError;
        StackTrace? persistenceTrace;
        Future<void> persist(MemberRecord next) async {
          record = next;
          try {
            await save(next, _describe(keys!, next));
          } catch (e, s) {
            persistenceError = e;
            persistenceTrace = s;
            rethrow;
          }
        }

        try {
          final sealed = await sealDeviceKeys(key: _key, device: device);
          await run(device, (created) async {
            keys = created;
            await persist(MemberRecord(
                device: sealed,
                group: await sealGroupKeys(key: _key, keys: created),
                commits: const {}));
          }, (commits) async {
            await persist(MemberRecord(
                device: sealed, group: record!.group, commits: commits));
          });
          return record!;
        } on GroupIncompleteException catch (e) {
          keys ??= e.keys;
          if (persistenceError != null)
            Error.throwWithStackTrace(persistenceError!, persistenceTrace!);
          final previous = record;
          if (previous == null) throw StateError('Unable to seal group keys');
          final partial = MemberRecord(
              device: previous.device,
              group: previous.group,
              commits: e.commits);
          if (e.commits.isNotEmpty) await persist(partial);
          throw IncompleteGroup(partial);
        } finally {
          keys?.dispose();
          device.dispose();
        }
      });

  GroupDescription _describe(GroupKeysHandle keys, MemberRecord record) {
    final info = keys.info();
    return (
      threshold: info.threshold,
      participants: info.participants,
      member: info.participant,
      fingerprint:
          List<int>.unmodifiable(groupFingerprint(info.transcriptHash)),
      complete: isGroupComplete(keys, record.commits)
    );
  }

  Future<T> _open<T>(MemberRecord record,
      FutureOr<T> Function(DeviceKeysHandle, GroupKeysHandle) action) async {
    final device = await openDeviceKeys(key: _key, record: record.device);
    try {
      final keys = await openGroupKeys(key: _key, record: record.group);
      try {
        final roster = keys.roster();
        try {
          if (roster.indexOf(device: device) != keys.info().participant) {
            throw const FormatException(
                'Device and group records do not match');
          }
        } finally {
          roster.dispose();
        }
        return await action(device, keys);
      } finally {
        keys.dispose();
      }
    } finally {
      device.dispose();
    }
  }

  /// Open both records and verify the peer signatures again.
  Future<GroupDescription> inspect(MemberRecord record) =>
      _run(() => _open(record, (_, keys) => _describe(keys, record)));

  /// Reveal a receiving address only after all commits and explicit comparison.
  Future<String> address(MemberRecord record,
          {required Network network,
          required Future<bool> Function(GroupDescription group) confirm}) =>
      _run(() => _open(record, (_, keys) async {
            final group = _describe(keys, record);
            if (!group.complete || !await confirm(group) || _closed) {
              throw StateError('Group not confirmed');
            }
            return groupAddress(keys: keys, network: network);
          }));

  /// Collect missing commitments without repeating key generation.
  Future<MemberRecord> complete(MemberRecord record,
          {required GroupLink link, required SaveMember save}) =>
      _run(() => _open(record, (device, keys) async {
            final info = keys.info();
            final held = <int, Uint8List>{};
            for (var i = 1; i <= info.participants; i++) {
              final signature = record.commits[i];
              if (i != info.participant &&
                  signature != null &&
                  signature.length == 64 &&
                  keys.verifyCommit(index: i, signature: signature))
                held[i] = signature;
            }
            final commits = await exchangeCommits(
                device: device, keys: keys, link: link, held: held);
            final updated = MemberRecord(
                device: record.device, group: record.group, commits: commits);
            await save(updated, _describe(keys, updated));
            return updated;
          }));

  /// Export one member, its restore metadata and peer confirmations. A new
  /// host should verify the fingerprint independently before receiving.
  Future<Uint8List> backup(MemberRecord record,
          {required String passphrase,
          required Network network,
          required int restoreHeight,
          required String name}) =>
      _run(() => _open(
          record,
          (device, keys) => exportMemberBackup(
              device: device,
              keys: keys,
              passphrase: passphrase,
              details: encodeBackupDetails((
                name: name,
                network: network,
                restoreHeight: restoreHeight,
                verified: false,
                commits: record.commits
              ), keys))));

  /// Rewrap under this vault. Persist the returned record and metadata
  /// atomically, rescan, and resolve outstanding proposals before signing.
  Future<
      ({
        MemberRecord record,
        Network network,
        int restoreHeight,
        String name
      })> restore(Uint8List file,
          {required String passphrase}) =>
      _run(() async {
        final result = await importMemberBackup(
            key: _key, file: _snapshot(file), passphrase: passphrase);
        final record = MemberRecord(
            device: result.deviceRecord,
            group: result.groupRecord,
            commits: const {});
        final details = await _open(
            record, (_, keys) => decodeBackupDetails(result.details, keys));
        return (
          record: MemberRecord(
              device: record.device,
              group: record.group,
              commits: details.commits),
          network: details.network,
          restoreHeight: details.restoreHeight,
          name: details.name
        );
      });
}
