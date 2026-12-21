import 'dart:async';
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import '../rust/api.dart';
import '../rust/api/ceremony.dart';
import '../rust/api/device.dart';
import '../rust/api/envelope.dart';
import '../rust/api/error.dart';
import 'link.dart';
import 'relay.dart';

/// One member's side of a ceremony, driven by the envelopes it receives in any
/// order. It never trusts the route of an envelope: round-1, confirmation and
/// commit envelopes are opened by the inbox, shares by the ceremony itself.
///
/// The ceremony ends in two steps. Once every confirmation verified, this
/// member holds its [keys]. It then sends every other member its commit (a
/// signature over the transcript hash) and is [committed] once it holds every
/// other member's commit: only then does it know that every member holds its
/// keys, so that funds sent to the group can be spent.
class CeremonyMember implements RelayMember {
  CeremonyMember._(this.device, this.roster, this.me, this.session, this._dkg,
      this._inbox, this._onKeys);

  final DeviceKeysHandle device;
  final RosterHandle roster;
  final int me;
  final Uint8List session;
  final DkgSession _dkg;
  final InboxHandle _inbox;
  final _round1 = <int, Uint8List>{};
  final _confirmations = <int, Uint8List>{};
  final _commits = <int, Uint8List>{};
  final _verified = <int>{};
  final FutureOr<void> Function(GroupKeysHandle keys)? _onKeys;
  bool _sharesSent = false, _confirmed = false, _commitSent = false;
  GroupKeysHandle? _keys;

  int get participants => roster.size();

  /// The group keys, once every confirmation verified.
  GroupKeysHandle? get keys => _keys;

  /// The other members' commits that verified, by participant index. Keep
  /// them: they are what another member needs to complete its group later
  /// ([exchangeCommits]).
  Map<int, Uint8List> get commits =>
      {for (final i in _verified) i: _commits[i]!};

  /// Whether every other member's commit verified: every member holds its
  /// keys.
  bool get committed => _keys != null && _verified.length == participants - 1;

  @override
  Uint8List? get result => committed ? _keys!.info().transcriptHash : null;

  /// Starts and returns the round-1 envelopes to send.
  /// [onKeys] runs once this member holds its keys, before its commit
  /// leaves: store the keys there (marked incomplete), so they are never
  /// only in memory once other members may count on them.
  static Future<(CeremonyMember, List<Outgoing>)> start({
    required DeviceKeysHandle device,
    required RosterHandle roster,
    required int me,
    required Uint8List session,
    FutureOr<void> Function(GroupKeysHandle keys)? onKeys,
  }) async {
    final dkg = await DkgSession.start(
        roster: roster, me: me, sessionId: session, device: device);
    final member = CeremonyMember._(device, roster, me, session, dkg,
        InboxHandle(session: session), onKeys);
    return (
      member,
      await member._sealToOthers(Kind.ceremonyCommitments, dkg.round1())
    );
  }

  Iterable<int> get _others sync* {
    for (var i = 1; i <= participants; i++) {
      if (i != me) yield i;
    }
  }

  Future<List<Outgoing>> _sealToOthers(Kind kind, Uint8List payload) async => [
        for (final to in _others)
          (
            recipient: to,
            envelope: await seal(
                device: device,
                roster: roster,
                session: session,
                kind: kind,
                sender: me,
                recipient: to,
                sequence: 0,
                payload: payload),
          )
      ];

  /// Takes one envelope addressed to this member and returns what to send.
  /// Throws [MultisigError] for an envelope that does not open (which names
  /// nobody) and for protocol faults.
  @override
  Future<List<Outgoing>> deliver(Uint8List envelope) async {
    final header = route(envelope: envelope);
    if (header.kind == Kind.ceremonyShare) {
      // Opened and kept inside Rust, which also accepts a share that arrives
      // before this member processed round 1.
      await _dkg.addShare(envelope: envelope, device: device);
      return _advance();
    }
    final received = await _inbox.receive(
        device: device, roster: roster, me: me, envelope: envelope);
    if (received.duplicate) return const [];
    switch (received.kind) {
      case Kind.ceremonyCommitments:
        _round1[received.sender] = received.payload;
      case Kind.ceremonyConfirmation:
        _confirmations[received.sender] = received.payload;
      case Kind.ceremonyCommit:
        // Checked once this member holds the keys (it may arrive earlier).
        _commits[received.sender] = received.payload;
      default:
        throw const GroupProtocolException('unexpected message kind');
    }
    return _advance();
  }

  Future<List<Outgoing>> _advance() async {
    final out = <Outgoing>[];
    if (!_sharesSent && _round1.length == participants - 1) {
      final sealed = await _dkg.receiveCommitments(
        messages: [
          for (final e in _round1.entries)
            IndexedBytes(index: e.key, bytes: e.value)
        ],
        device: device,
      );
      _sharesSent = true;
      out.addAll(sealed.map((s) => (recipient: s.index, envelope: s.bytes)));
    }
    if (_sharesSent && !_confirmed && _dkg.hasAllShares()) {
      final confirmation = await _dkg.confirm(device: device);
      _confirmed = true;
      out.addAll(await _sealToOthers(Kind.ceremonyConfirmation, confirmation));
    }
    if (_confirmed &&
        _keys == null &&
        _confirmations.length == participants - 1) {
      _keys = await _dkg.complete(confirmations: [
        for (final e in _confirmations.entries)
          IndexedBytes(index: e.key, bytes: e.value)
      ]);
    }
    final keys = _keys;
    if (keys != null) {
      if (!_commitSent) {
        _commitSent = true;
        await _onKeys?.call(keys);
        out.addAll(await _sealToOthers(
            Kind.ceremonyCommit, await keys.commit(device: device)));
      }
      // Only verified commits count. The sender signed this statement: a
      // commit that does not verify over a transcript every member confirmed
      // is that sender's fault, and the group is not usable.
      for (final MapEntry(key: sender, value: commit) in _commits.entries) {
        if (_verified.contains(sender)) continue;
        if (!keys.verifyCommit(index: sender, signature: commit)) {
          throw GroupProtocolException('member $sender sent an invalid commit');
        }
        _verified.add(sender);
      }
    }
    return out;
  }
}

/// The length of a ceremony's transcript hash.
const transcriptHashLength = 64;

/// A ceremony that finished for this device (it holds its keys) without
/// confirming that every other member holds theirs: the commit round did not
/// complete. Keep [keys] — never discard them, other members may hold a
/// working group — but do not show the group's address or receive funds
/// until every member's commit is collected.
class GroupIncompleteException implements Exception {
  const GroupIncompleteException(this.keys, this.reason,
      [this.commits = const {}]);

  final GroupKeysHandle keys;
  final String reason;

  /// The other members' commits this device did verify. Store them with the
  /// keys, and complete the group later with [exchangeCommits].
  final Map<int, Uint8List> commits;

  @override
  String toString() => 'GroupIncompleteException: $reason';
}

/// The parameters a coordinator proposes.
class CeremonySetup {
  const CeremonySetup(
      {required this.threshold,
      required this.members,
      required this.session,
      this.name});

  /// The name the coordinator gave the group, offered to every member as
  /// theirs. Only a label: each phone keeps its own, and it plays no part
  /// in the keys or the fingerprint.
  final String? name;

  final int threshold;

  /// Every member's public keys, in participant order (the coordinator is 1).
  final List<Uint8List> members;

  /// The session, derived from every member's fresh nonce.
  final Uint8List session;
}

/// The session of one ceremony: its parameters, the roster and a fresh nonce
/// from every member. No member, not even the coordinator, can make another
/// take part twice in one session, so its signed messages can never be
/// replayed into a second run to frame it.
Uint8List ceremonySession(
    int threshold, List<Uint8List> members, List<Uint8List> nonces) {
  final n = members.length;
  return deriveSessionId(label: 'monero-multisig/ceremony-run/v1', parts: [
    Uint8List.fromList([threshold & 0xff, threshold >> 8, n & 0xff, n >> 8]),
    for (var i = 0; i < n; i++) ...[members[i], nonces[i]],
  ]);
}

/// The group fingerprint people compare in person: 16 symbols of 5 bits (80
/// bits) from the transcript hash, enough that a dishonest coordinator cannot
/// search for two different groups with the same fingerprint.
List<int> groupFingerprint(Uint8List transcriptHash) {
  var bits = BigInt.zero;
  for (final byte in transcriptHash.take(10)) {
    bits = (bits << 8) | BigInt.from(byte);
  }
  return [
    for (var i = 15; i >= 0; i--) ((bits >> (i * 5)) & BigInt.from(31)).toInt()
  ];
}

Uint8List _freshNonce() {
  final random = Random.secure();
  return Uint8List.fromList(List.generate(32, (_) => random.nextInt(256)));
}

/// Runs a ceremony as the coordinator (participant 1) with one [GroupLink]
/// per other member, in the order they joined. Each member first sends its
/// public keys and a fresh nonce; the coordinator then sends everyone the
/// parameters and every member's keys and nonce, and forwards envelopes until
/// every member reports it is committed.
///
/// The coordinator only routes envelopes it cannot read or forge. It does
/// choose the roster, which is why every member must compare the group's
/// fingerprint ([groupFingerprint]) and account for every member in person.
///
/// Throws [GroupIncompleteException] (with the keys) when the ceremony failed
/// after this device obtained its keys but before every commit arrived.
Future<GroupKeysHandle> coordinateCeremony({
  required DeviceKeysHandle device,
  required int threshold,
  required List<GroupLink> links,
  String? name,
  void Function(CeremonySetup setup)? onSetup,
  FutureOr<void> Function(GroupKeysHandle keys)? onKeys,
  FutureOr<void> Function(Map<int, Uint8List> commits)? onCommitted,
}) async {
  final CeremonyMember local;
  final List<Outgoing> first;
  final Uint8List session;
  try {
    final members = <Uint8List>[device.publicKeys()];
    final nonces = <Uint8List>[_freshNonce()];
    for (final link in links) {
      final hello = await link.receive();
      if (hello['t'] != 'hello')
        throw const GroupProtocolException('expected hello');
      members.add(bytesField(hello, 'keys', max: 2048));
      nonces.add(bytesField(hello, 'nonce', length: 32));
    }
    // Refuses repeated keys, so no device holds two places.
    final roster = RosterHandle(threshold: threshold, members: members);
    session = ceremonySession(threshold, members, nonces);
    final label = cleanGroupName(name);
    onSetup?.call(CeremonySetup(
        threshold: threshold, members: members, session: session, name: label));
    // The setup, then one message per member: a nearby frame cannot carry
    // more than about four members' keys at once.
    for (var i = 0; i < links.length; i++) {
      await links[i].send({
        't': 'setup',
        'threshold': threshold,
        'participants': members.length,
        'index': i + 2,
        if (label != null) 'name': label,
      });
      for (var m = 0; m < members.length; m++) {
        await links[i].send({
          't': 'member',
          'index': m + 1,
          'keys': base64.encode(members[m]),
          'nonce': base64.encode(nonces[m]),
        });
      }
    }
    await awaitReady({for (var i = 0; i < links.length; i++) i + 2: links[i]});
    (local, first) = await CeremonyMember.start(
        device: device,
        roster: roster,
        me: 1,
        session: session,
        onKeys: onKeys);
  } catch (e) {
    await abortAll(links, e);
    rethrow;
  }
  try {
    await coordinateRelay(
      me: 1,
      session: session,
      links: {for (var i = 0; i < links.length; i++) i + 2: links[i]},
      local: local,
      first: first,
      resultLength: transcriptHashLength,
    );
  } catch (e) {
    final keys = local.keys;
    // Every member committed: the group is complete whatever failed after.
    if (local.committed) {
      await onCommitted?.call(local.commits);
      return keys!;
    }
    if (keys != null) {
      throw GroupIncompleteException(keys, abortReason(e), local.commits);
    }
    rethrow;
  }
  await onCommitted?.call(local.commits);
  return local.keys!;
}

/// Runs a ceremony as a member that joins through [link]. [accept] sees the
/// setup and returns whether this member agrees to it (the UI asks the user).
///
/// Returns the keys once this member is committed, even if the link fails
/// afterwards. Throws [GroupIncompleteException] (with the keys) when it
/// fails after this device obtained its keys but before it was committed.
Future<GroupKeysHandle> joinCeremony({
  required DeviceKeysHandle device,
  required GroupLink link,
  required FutureOr<bool> Function(CeremonySetup setup) accept,
  FutureOr<void> Function(GroupKeysHandle keys)? onKeys,
  FutureOr<void> Function(Map<int, Uint8List> commits)? onCommitted,
  Duration finishTimeout = const Duration(seconds: 60),
}) async {
  CeremonyMember? member;
  try {
    final nonce = _freshNonce();
    await link.send({
      't': 'hello',
      'keys': base64.encode(device.publicKeys()),
      'nonce': base64.encode(nonce),
    });
    final setup = await link.receive();
    if (setup['t'] != 'setup')
      throw const GroupProtocolException('expected setup');
    final n = intField(setup, 'participants', 2, 16);
    final threshold = intField(setup, 'threshold', 2, n);
    final me = intField(setup, 'index', 2, n);
    final name = setup['name'];
    // Only a label, cleaned like any name typed here; nothing longer than a
    // name is read.
    if (name != null &&
        (name is! String || name.length > 4 * groupNameMaxLength)) {
      throw const GroupProtocolException('malformed name');
    }
    final members = <Uint8List>[], nonces = <Uint8List>[];
    for (var m = 1; m <= n; m++) {
      final message = await link.receive();
      if (message['t'] != 'member' || intField(message, 'index', m, m) != m) {
        throw const GroupProtocolException('malformed members');
      }
      members.add(bytesField(message, 'keys', max: 2048));
      nonces.add(bytesField(message, 'nonce', length: 32));
    }
    final roster = RosterHandle(threshold: threshold, members: members);
    // The coordinator must have placed this device where it says, with the
    // nonce it sent: the session is fresh for this member.
    if (roster.indexOf(device: device) != me ||
        !constantTimeEqual(nonces[me - 1], nonce)) {
      throw const GroupProtocolException('this device is not in the roster');
    }
    final session = ceremonySession(threshold, members, nonces);
    if (!await accept(CeremonySetup(
        threshold: threshold,
        members: members,
        session: session,
        name: cleanGroupName(name)))) {
      throw const GroupProtocolException('declined');
    }
    await link.send({'t': 'ready'});

    final (started, first) = await CeremonyMember.start(
        device: device,
        roster: roster,
        me: me,
        session: session,
        onKeys: onKeys);
    member = started;
    for (final o in first) {
      await sendEnvelope(link, o.envelope);
    }
    await followRelay(
        link: link,
        member: started,
        resultLength: transcriptHashLength,
        finishTimeout: finishTimeout);
  } catch (e) {
    if (member == null || !member.committed) {
      await abortAll([link], e);
      final keys = member?.keys;
      if (keys != null) {
        throw GroupIncompleteException(keys, abortReason(e), member!.commits);
      }
      rethrow;
    }
  }
  // Persistence errors are local failures. Do not retry a host callback
  // inside the transport recovery path.
  await onCommitted?.call(member.commits);
  return member.keys!;
}

/// Completes a group whose creation ended before every commit arrived (or
/// helps another member complete it): this member and the one on [link]
/// send each other every commit they hold, including their own, and each
/// keeps those that verify for this group. Returns every commit this member
/// now holds; the group is complete for it once [isGroupComplete] says so.
///
/// Commits are signatures over the group's transcript hash, so anyone may
/// carry them: the link does not need to be trusted.
Future<Map<int, Uint8List>> exchangeCommits({
  required GroupKeysHandle keys,
  required DeviceKeysHandle device,
  required GroupLink link,
  Map<int, Uint8List> held = const {},
}) async {
  final info = keys.info();
  final me = info.participant;
  final mine = await keys.commit(device: device);
  await link.send({
    't': 'commits',
    'group': base64.encode(info.transcriptHash),
    'commits': {
      '$me': base64.encode(mine),
      for (final e in held.entries) '${e.key}': base64.encode(e.value),
    },
  });
  final theirs = await link.receive();
  if (theirs['t'] != 'commits') {
    throw const GroupProtocolException('expected commits');
  }
  if (!constantTimeEqual(
      bytesField(theirs, 'group', length: transcriptHashLength),
      info.transcriptHash)) {
    throw const GroupProtocolException('a member of another group');
  }
  final raw = theirs['commits'];
  if (raw is! Map || raw.length > 16) {
    throw const GroupProtocolException('malformed commits');
  }
  final result = Map.of(held);
  for (final MapEntry(:key, :value) in raw.entries) {
    final index = int.tryParse('$key');
    if (index == null || '$index' != key || index == me) continue;
    final commit = bytesField({'c': value}, 'c', length: 64);
    if (keys.verifyCommit(index: index, signature: commit)) {
      result[index] = commit;
    }
  }
  return result;
}

/// Whether [commits] holds a verified commit from every other member: every
/// member holds its keys, so the group may show its address and receive funds.
bool isGroupComplete(GroupKeysHandle keys, Map<int, Uint8List> commits) {
  final info = keys.info();
  for (var i = 1; i <= info.participants; i++) {
    if (i == info.participant) continue;
    final commit = commits[i];
    if (commit == null || !keys.verifyCommit(index: i, signature: commit)) {
      return false;
    }
  }
  return true;
}
