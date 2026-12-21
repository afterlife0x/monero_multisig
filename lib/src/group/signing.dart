import 'dart:async';
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import '../rust/api.dart';
import '../rust/api/ceremony.dart';
import '../rust/api/device.dart';
import '../rust/api/envelope.dart';
import '../rust/api/signing.dart';
import '../rust/api/wallet.dart';
import 'link.dart';
import 'relay.dart';
import 'reservation.dart';

/// The length of a transaction hash.
const transactionHashLength = 32;

/// The session of one signing attempt: the proposal plus a fresh nonce from
/// every signer. Re-running a proposal is a new session, so a signer never
/// signs two different preprocesses (or shares) in one session, and nobody
/// can turn a retry into an equivocation proof against it.
Uint8List signingRunSession(Uint8List proposalId, Map<int, Uint8List> nonces) {
  final indexes = nonces.keys.toList()..sort();
  return deriveSessionId(label: 'monero-multisig/signing-run/v1', parts: [
    proposalId,
    for (final i in indexes)
      Uint8List.fromList([i & 0xff, i >> 8, ...nonces[i]!]),
  ]);
}

Uint8List _freshNonce() {
  final random = Random.secure();
  return Uint8List.fromList(List.generate(32, (_) => random.nextInt(256)));
}

/// One signer's side of signing one proposal, driven by the envelopes it
/// receives in any order. Every envelope is opened and checked by the inbox:
/// its signer must be one of the proposal's signers.
class SigningMember implements RelayMember {
  SigningMember._(this.device, this.roster, this.me, this.summary, this.session,
      this._session, this._inbox, this._reservation);

  final DeviceKeysHandle device;
  final RosterHandle roster;
  final int me;

  /// The proposal, as this member reconstructed it.
  final Summary summary;

  /// This attempt's session (see [signingRunSession]).
  final Uint8List session;
  final SigningSession _session;
  final InboxHandle _inbox;
  final _preprocesses = <int, Uint8List>{};
  final _shares = <int, Uint8List>{};
  final SigningReservation _reservation;
  SignedTransaction? _signed;

  /// Whether this member's share left the device. Once it has, the other
  /// signers may be able to complete the transaction, so its inputs must stay
  /// reserved.
  bool get shareSent => _reservation.retained;

  /// The signed transaction, once every share verified.
  SignedTransaction? get signed => _signed;

  @override
  Uint8List? get result => _signed?.hash();

  Iterable<int> get _others => summary.signers.where((s) => s != me);

  /// Approves the proposal (which checks it against [wallet] and reserves its
  /// inputs) and returns the preprocess envelopes to send, in [session]. Call
  /// only after the device owner accepted [summary].
  static Future<(SigningMember, List<Outgoing>)> start({
    required DeviceKeysHandle device,
    required GroupKeysHandle keys,
    required WalletHandle wallet,
    required Uint8List proposal,
    required Summary summary,
    required Network network,
    required Uint8List session,
    SigningPersistence? persistence,
  }) async {
    persistence?.checkActive();
    final id = Uint8List.fromList(summary.id);
    final reservation = SigningReservation(persistence,
        alreadyPending:
            wallet.pending().any((p) => constantTimeEqual(p.id, id)),
        release: () => wallet.forgetProposal(proposalId: id));
    final me = keys.info().participant;
    final signing = await SigningSession.approve(
        keys: keys, wallet: wallet, proposal: proposal, network: network);
    RosterHandle? roster;
    InboxHandle? inbox;
    try {
      await reservation.checkpoint();
      roster = keys.roster();
      inbox = InboxHandle(session: session);
      final member = SigningMember._(
          device, roster, me, summary, session, signing, inbox, reservation);
      final first = await member._sealToOthers(
          Kind.signingPreprocess, signing.preprocess());
      persistence?.checkActive();
      return (member, first);
    } catch (_) {
      signing.dispose();
      inbox?.dispose();
      roster?.dispose();
      await reservation.rollback();
      rethrow;
    }
  }

  /// Releases the round state. The caller owns any returned transaction.
  void dispose() {
    _inbox.dispose();
    _session.dispose();
    roster.dispose();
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

  @override
  Future<List<Outgoing>> deliver(Uint8List envelope) async {
    final received = await _inbox.receive(
        device: device, roster: roster, me: me, envelope: envelope);
    if (received.duplicate) return const [];
    if (received.sender == me || !summary.signers.contains(received.sender)) {
      throw const GroupProtocolException('message from a non-signer');
    }
    switch (received.kind) {
      case Kind.signingPreprocess:
        _preprocesses[received.sender] = received.payload;
      case Kind.signingShare:
        _shares[received.sender] = received.payload;
      default:
        throw const GroupProtocolException('unexpected message kind');
    }
    return _advance();
  }

  Future<List<Outgoing>> _advance() async {
    final others = summary.signers.length - 1;
    final out = <Outgoing>[];
    if (!shareSent && _preprocesses.length == others) {
      _reservation.persistence?.checkActive();
      final share = await _session.sign(preprocesses: [
        for (final e in _preprocesses.entries)
          IndexedBytes(index: e.key, bytes: e.value)
      ]);
      out.addAll(await _sealToOthers(Kind.signingShare, share));
      // From here on the share is treated as given out: the caller sends
      // these envelopes next.
      _reservation.retain();
    }
    if (shareSent && _signed == null && _shares.length == others) {
      _signed = await _session.complete(shares: [
        for (final e in _shares.entries)
          IndexedBytes(index: e.key, bytes: e.value)
      ]);
    }
    return out;
  }
}

/// A proposal a member was asked to sign, for the UI to show before the user
/// approves it.
class SigningRequest {
  const SigningRequest({required this.proposer, required this.summary});

  /// The member who proposed it (its signature was verified).
  final int proposer;

  /// What the proposal does, reconstructed by this device from the proposal
  /// alone.
  final Summary summary;
}

/// Signs [proposal] as its proposer, with one [GroupLink] to each other
/// signer. Each signer says which group and member it is; the proposer sends
/// each the proposal in a signed envelope, approves it itself (reserving its
/// inputs), and forwards preprocesses and shares until every signer reports
/// the same transaction. Returns the signed transaction, which anyone may
/// publish.
///
/// If signing fails before this device's share left it, the proposal is
/// released from [wallet]; after that its inputs stay reserved, since the
/// others may still complete the transaction.
Future<SignedTransaction> coordinateSigning({
  required DeviceKeysHandle device,
  required GroupKeysHandle keys,
  required WalletHandle wallet,
  required Uint8List proposal,
  required Network network,
  required List<GroupLink> links,
  SigningPersistence? persistence,
}) async {
  final info = keys.info();
  final me = info.participant;
  SigningMember? local;
  final byIndex = <int, GroupLink>{};
  try {
    final summary = await summarize(keys: keys, proposal: proposal);
    if (summary.network != network) {
      throw const GroupProtocolException('the proposal is for another network');
    }
    if (!summary.signers.contains(me)) {
      throw const GroupProtocolException('the proposer must sign');
    }
    if (links.length != summary.signers.length - 1) {
      throw const GroupProtocolException('one link per other signer');
    }
    final nonces = <int, Uint8List>{me: _freshNonce()};
    for (final link in links) {
      final hello = await link.receive();
      if (hello['t'] != 'hello') {
        throw const GroupProtocolException('expected hello');
      }
      if (!constantTimeEqual(
          bytesField(hello, 'group', length: info.groupKey.length),
          info.groupKey)) {
        throw const GroupProtocolException('a member of another group');
      }
      final index = intField(hello, 'index', 1, info.participants);
      if (index == me ||
          !summary.signers.contains(index) ||
          byIndex.containsKey(index)) {
        throw const GroupProtocolException('not one of the signers');
      }
      byIndex[index] = link;
      nonces[index] = bytesField(hello, 'nonce', length: 32);
    }
    final session = signingRunSession(summary.id, nonces);
    final roster = keys.roster();
    try {
      for (final MapEntry(key: index, value: link) in byIndex.entries) {
        await link.send({
          't': 'run',
          'nonces': {
            for (final e in nonces.entries) '${e.key}': base64.encode(e.value)
          },
        });
        await sendEnvelope(
            link,
            await seal(
                device: device,
                roster: roster,
                session: summary.id,
                kind: Kind.signingProposal,
                sender: me,
                recipient: index,
                sequence: 0,
                payload: proposal));
      }
    } finally {
      roster.dispose();
    }
    // Every signer accepted before this device approves (reserving its
    // inputs and creating nonces).
    await awaitReady(byIndex);
    final (member, first) = await SigningMember.start(
        device: device,
        keys: keys,
        wallet: wallet,
        proposal: proposal,
        summary: summary,
        persistence: persistence,
        network: network,
        session: session);
    local = member;
    await coordinateRelay(
      me: me,
      session: session,
      links: byIndex,
      local: member,
      first: first,
      resultLength: transactionHashLength,
    );
    return member.signed!;
  } catch (e) {
    // A report may fail after local completion. Ownership transfers to
    // the caller only on a successful return.
    local?.signed?.dispose();
    // coordinateRelay aborts the links itself; before it, abort them here.
    if (local == null) await abortAll(links, e);
    await local?._reservation.rollback();
    rethrow;
  } finally {
    local?.dispose();
  }
}

/// Signs as a member that joins the proposer through [link]. [accept] sees
/// the proposal, as this device reconstructs it, and returns whether the user
/// approves it. Returns the signed transaction, which anyone may publish.
///
/// A proposal whose fee exceeds [maxFee] (atomic units, the most this app is
/// willing to pay) is refused before the user is asked: the proposer chose
/// the fee rate, and it could have been inflated by it or by its node.
///
/// A proposal for another [network] than the app's is refused too, and
/// approving also checks the proposal against [wallet]: every input must be
/// an output this wallet counts, and the proposal must replace any pending
/// one.
///
/// The same release rule as [coordinateSigning] applies.
Future<SignedTransaction> joinSigning({
  required DeviceKeysHandle device,
  required GroupKeysHandle keys,
  required WalletHandle wallet,
  required GroupLink link,
  required Network network,
  required BigInt maxFee,
  required FutureOr<bool> Function(SigningRequest request) accept,
  SigningPersistence? persistence,
}) async {
  final info = keys.info();
  final me = info.participant;
  SigningMember? member;
  try {
    final nonce = _freshNonce();
    await link.send({
      't': 'hello',
      'group': base64.encode(info.groupKey),
      'index': me,
      'nonce': base64.encode(nonce),
    });
    final run = await link.receive();
    if (run['t'] == 'abort') {
      throw GroupProtocolException(
          'the proposer aborted (unverified reason: ${peerText(run['reason'])})');
    }
    final rawNonces = run['nonces'];
    if (run['t'] != 'run' || rawNonces is! Map || rawNonces.length > 16) {
      throw const GroupProtocolException('expected the run');
    }
    final nonces = <int, Uint8List>{};
    for (final MapEntry(:key, :value) in rawNonces.entries) {
      final index = int.tryParse('$key');
      // Only canonical decimal keys: '01' or '+1' must not alias '1'.
      if (index == null ||
          '$index' != key ||
          index < 1 ||
          index > info.participants) {
        throw const GroupProtocolException('malformed run');
      }
      nonces[index] = bytesField({'n': value}, 'n', length: 32);
    }
    // This attempt's session includes this member's fresh nonce.
    if (!constantTimeEqual(nonces[me] ?? Uint8List(0), nonce)) {
      throw const GroupProtocolException(
          'the run does not include this member');
    }
    final assembler = EnvelopeAssembler();
    Uint8List? envelope;
    while (envelope == null) {
      final message = await link.receive();
      switch (message['t']) {
        case 'part':
          envelope = assembler.add(message);
        case 'abort':
          throw GroupProtocolException(
              'the proposer aborted (unverified reason: ${peerText(message['reason'])})');
        default:
          throw const GroupProtocolException('expected the proposal');
      }
    }
    // The route only says which session's inbox to open it with; the inbox
    // checks the signature, the session and that it is for this member.
    final header = route(envelope: envelope);
    if (header.kind != Kind.signingProposal) {
      throw const GroupProtocolException('expected the proposal');
    }
    final inbox = InboxHandle(session: header.session);
    final roster = keys.roster();
    final Received received;
    try {
      received = await inbox.receive(
          device: device, roster: roster, me: me, envelope: envelope);
    } finally {
      inbox.dispose();
      roster.dispose();
    }
    if (received.kind != Kind.signingProposal) {
      throw const GroupProtocolException('expected the proposal');
    }
    final proposal = received.payload;
    final summary = await summarize(keys: keys, proposal: proposal);
    // The envelope's session must be this proposal, and both its sender and
    // this member must sign it.
    if (!constantTimeEqual(summary.id, header.session) ||
        !summary.signers.contains(received.sender) ||
        !summary.signers.contains(me)) {
      throw const GroupProtocolException('a proposal not for this member');
    }
    // The run must name exactly the proposal's signers.
    final signers = summary.signers.toSet();
    if (nonces.length != signers.length ||
        !nonces.keys.every(signers.contains)) {
      throw const GroupProtocolException('the run does not match the signers');
    }
    if (summary.network != network) {
      throw const GroupProtocolException('the proposal is for another network');
    }
    if (summary.fee > maxFee) {
      throw const GroupProtocolException('the fee is above the limit');
    }
    if (!await accept(
        SigningRequest(proposer: received.sender, summary: summary))) {
      throw const GroupProtocolException('declined');
    }
    final (started, first) = await SigningMember.start(
        device: device,
        keys: keys,
        wallet: wallet,
        proposal: proposal,
        summary: summary,
        persistence: persistence,
        network: network,
        session: signingRunSession(summary.id, nonces));
    member = started;
    await link.send({'t': 'ready'});
    for (final o in first) {
      await sendEnvelope(link, o.envelope);
    }
    await followRelay(
        link: link, member: started, resultLength: transactionHashLength);
    return started.signed!;
  } catch (e) {
    member?.signed?.dispose();
    await abortAll([link], e);
    await member?._reservation.rollback();
    rethrow;
  } finally {
    member?.dispose();
  }
}
