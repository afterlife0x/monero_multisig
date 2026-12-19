import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import '../rust/api/envelope.dart';
import '../rust/api/error.dart';
import 'link.dart';

/// A sealed envelope and the member it is for.
typedef Outgoing = ({int recipient, Uint8List envelope});

/// One member's side of a protocol run over envelopes: it takes the envelopes
/// addressed to it, in any order, and says what to send and when it is done.
abstract interface class RelayMember {
  /// Takes one envelope addressed to this member and returns what to send.
  Future<List<Outgoing>> deliver(Uint8List envelope);

  /// The hash every member must agree on, once this member is done: the
  /// transcript hash of a ceremony, the transaction hash of a signing.
  Uint8List? get result;
}

/// Runs the coordinator's side: the coordinator takes part as [me] through
/// [local], and forwards envelopes between the members linked by [links]
/// (keyed by participant index). It returns once every linked member reported
/// the same result as [local], after telling them to finish.
///
/// The coordinator reads only the cleartext route of each envelope, which is
/// not authenticated: it is used to forward, and to refuse envelopes that
/// claim another sender than the member on their link or another session.
/// Members open and check every envelope themselves.
///
/// On any failure, every member is told to abort, with the reason. Nothing
/// more is sent after a failure, and this returns (or throws) only once the
/// local member is idle, so its state (for signing: whether its share left)
/// is final when the caller looks at it.
Future<void> coordinateRelay({
  required int me,
  required Uint8List session,
  required Map<int, GroupLink> links,
  required RelayMember local,
  required List<Outgoing> first,
  required int resultLength,
}) async {
  final done = <int, Uint8List>{};
  final failure = Completer<Never>();
  final allDone = Completer<void>();

  void fail(Object error, [StackTrace? stack]) {
    if (!failure.isCompleted) failure.completeError(error, stack);
  }

  Future<void> send(GroupLink link, Uint8List envelope) async {
    // After a failure nothing leaves: a share computed by an action already
    // running must not reach anyone.
    if (failure.isCompleted) return;
    try {
      await sendEnvelope(link, envelope);
    } catch (_) {
      // A member that left usually said why first: give its reader a moment
      // to report that reason before this send error.
      await Future.any([
        failure.future.then((_) {}, onError: (Object _) {}),
        Future<void>.delayed(const Duration(seconds: 2)),
      ]);
      rethrow;
    }
  }

  Future<void> dispatch(List<Outgoing> out) async {
    for (final o in out) {
      final link = links[o.recipient];
      if (link == null) throw const GroupProtocolException('bad recipient');
      await send(link, o.envelope);
    }
  }

  // Serialises every action on the local member and the links. Actions
  // queued after a failure do not run.
  var queue = Future<void>.value();
  void enqueue(Future<void> Function() action) {
    queue = queue
        .then((_) => failure.isCompleted ? null : action())
        .catchError((Object e, StackTrace s) => fail(e, s));
  }

  void checkDone() {
    final mine = local.result;
    if (mine == null || done.length != links.length || allDone.isCompleted) {
      return;
    }
    for (final reported in done.values) {
      if (!constantTimeEqual(reported, mine)) {
        fail(const GroupProtocolException('members reached different results'));
        return;
      }
    }
    allDone.complete();
  }

  enqueue(() async {
    await dispatch(first);
    // A protocol with one other member may already be done locally.
    checkDone();
  });
  for (final MapEntry(key: index, value: link) in links.entries) {
    unawaited(() async {
      final assembler = EnvelopeAssembler();
      while (!allDone.isCompleted && !failure.isCompleted) {
        final message = await link.receive();
        switch (message['t']) {
          case 'part':
            final envelope = assembler.add(message);
            if (envelope == null) continue;
            final header = route(envelope: envelope);
            // Hygiene: a member may only send as itself, in this session.
            if (header.sender != index ||
                !constantTimeEqual(header.session, session)) {
              throw const GroupProtocolException(
                  'envelope from the wrong member');
            }
            final to = header.recipient;
            if (to == me) {
              enqueue(() async {
                await dispatch(await local.deliver(envelope));
                checkDone();
              });
            } else if (to != index && links.containsKey(to)) {
              enqueue(() => send(links[to]!, envelope));
            } else {
              throw const GroupProtocolException('bad recipient');
            }
          case 'done':
            if (done.containsKey(index)) {
              throw const GroupProtocolException('repeated done');
            }
            done[index] = bytesField(message, 'hash', length: resultLength);
            enqueue(() async => checkDone());
          case 'abort':
            // The index comes from an unauthenticated hello and the text
            // from the member: neither is evidence.
            throw GroupProtocolException('the device linked as member $index '
                'aborted (unverified reason: ${peerText(message['reason'])})');
          default:
            throw const GroupProtocolException('unexpected message');
        }
      }
    }()
        .catchError((Object e, StackTrace s) => fail(e, s)));
  }

  try {
    await Future.any([allDone.future, failure.future]);
  } catch (e) {
    await abortAll(links.values, e);
    // Let an action already running on the local member finish (it sends
    // nothing now), so the caller sees its final state.
    await queue;
    rethrow;
  }
  // Every member already reported the same result: the protocol is done.
  // 'finish' only lets members stop waiting, so a link that fails now does
  // not undo anything.
  final result = base64.encode(local.result!);
  for (final link in links.values) {
    await _notify(link, {'t': 'finish', 'hash': result});
  }
}

/// Runs a member's side after its setup: delivers envelopes from the
/// coordinator to [member], sends back what it produces, reports its result
/// once, and returns when the coordinator says every member agreed.
///
/// Once this member reported its result it holds everything it needs (the
/// committed keys, or the signed transaction): if 'finish' does not come
/// within [finishTimeout], it returns anyway rather than wait for a
/// coordinator that withholds it.
Future<void> followRelay({
  required GroupLink link,
  required RelayMember member,
  required int resultLength,
  Duration finishTimeout = const Duration(seconds: 60),
}) async {
  final assembler = EnvelopeAssembler();
  var reported = false;
  Future<void> report() async {
    final result = member.result;
    if (result == null || reported) return;
    reported = true;
    await link.send({'t': 'done', 'hash': base64.encode(result)});
  }

  // A protocol with one other member may already be done locally.
  await report();
  // One deadline from the moment this member reported, not one per message:
  // a coordinator trickling messages cannot extend it.
  DateTime? finishBy;
  while (true) {
    final Map<String, Object?> message;
    if (reported) {
      finishBy ??= DateTime.now().add(finishTimeout);
      final left = finishBy.difference(DateTime.now());
      if (left <= Duration.zero) return;
      try {
        message = await link.receive().timeout(left);
      } on TimeoutException {
        return;
      }
    } else {
      message = await link.receive();
    }
    switch (message['t']) {
      case 'part':
        final envelope = assembler.add(message);
        if (envelope == null) continue;
        for (final o in await member.deliver(envelope)) {
          await sendEnvelope(link, o.envelope);
        }
        await report();
      case 'finish':
        final result = member.result;
        if (result == null) {
          throw const GroupProtocolException('finished early');
        }
        // The coordinator's own result: it compared ours with it.
        final theirs = bytesField(message, 'hash', length: resultLength);
        if (!constantTimeEqual(theirs, result)) {
          throw const GroupProtocolException(
              'members reached different results');
        }
        return;
      case 'abort':
        // The coordinator wrote this text: it is not evidence against anyone.
        throw GroupProtocolException(
            'the coordinator aborted (unverified reason: ${peerText(message['reason'])})');
      default:
        throw const GroupProtocolException('unexpected message');
    }
  }
}

/// Waits until every link says its member accepted (`ready`). A member that
/// declined or failed sends `abort` instead, and its reason is reported.
/// Nothing is computed or reserved before every member accepted.
Future<void> awaitReady(Map<int, GroupLink> links) async {
  for (final MapEntry(key: index, value: link) in links.entries) {
    final message = await link.receive();
    switch (message['t']) {
      case 'ready':
        continue;
      case 'abort':
        throw GroupProtocolException('the device linked as member $index '
            'aborted (unverified reason: ${peerText(message['reason'])})');
      default:
        throw const GroupProtocolException('expected ready');
    }
  }
}

/// A peer's free text, made safe to show inside a message: only a string,
/// one line, printable characters, at most 160 of them. It stays unverified.
String peerText(Object? value) {
  if (value is! String) return '?';
  final clean = value.replaceAll(RegExp(r'[\x00-\x1f\x7f-\x9f()]'), ' ');
  return clean.length > 160 ? '${clean.substring(0, 160)}...' : clean;
}

// Terminal notifications are best effort. A closed host link can throw
// synchronously, before returning a Future. Neither failure mode should
// replace the protocol outcome or prevent cleanup of a reservation.
Future<void> _notify(GroupLink link, Map<String, Object?> message) async {
  try {
    await link.send(message);
  } catch (_) {
    // Continue with the remaining links.
  }
}

/// Tells every link to abort, with the reason, ignoring links that fail.
Future<void> abortAll(Iterable<GroupLink> links, Object error) async {
  final reason = abortReason(error);
  for (final link in links) {
    await _notify(link, {'t': 'abort', 'reason': reason});
  }
}

/// A short reason to send with an abort.
String abortReason(Object error) => switch (error) {
      MultisigError(:final message) => message,
      GroupProtocolException(:final reason) => reason,
      _ => 'failed',
    };

/// Compares two byte strings without stopping at the first difference.
bool constantTimeEqual(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff == 0;
}
