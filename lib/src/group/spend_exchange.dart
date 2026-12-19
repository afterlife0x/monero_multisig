import 'dart:convert';
import 'dart:typed_data';

import '../rust/api/wallet.dart';
import 'ceremony.dart';
import 'link.dart';
import 'relay.dart' show constantTimeEqual;

/// Maximum number of payments transferred per direction in one exchange.
const maxSpendsPerExchange = 64;

// The original greeting can contain 256 IDs. Send only 64 so a greeting
// fits inside a 6144-byte encrypted Nearby frame. The optional inventory
// size negotiates queries for IDs beyond the greeting.
List<String> _ids(Object? field, int limit) {
  if (field is! List || field.length > limit) {
    throw const GroupProtocolException('malformed payment ids');
  }
  return [
    for (final id in field)
      base64.encode(bytesField({'i': id}, 'i', length: 32))
  ];
}

Future<List<Uint8List>> exchangeSpendRecords({
  required Uint8List group,
  required int member,
  required int participants,
  required List<KnownSpend> mine,
  required GroupLink link,
  required bool first,
}) async {
  final ids = mine.map((spend) => base64.encode(spend.proposalId)).toList();
  await link.send({
    't': 'spends',
    'group': base64.encode(group),
    'member': member,
    'known': ids.take(maxSpendsPerExchange).toList(),
    'inventory': ids.length,
    'first': first,
  });
  final hello = await link.receive();
  if (hello['t'] != 'spends')
    throw const GroupProtocolException('expected spends');
  if (!constantTimeEqual(
      bytesField(hello, 'group', length: transcriptHashLength), group)) {
    throw const GroupProtocolException('a member of another group');
  }
  if (intField(hello, 'member', 1, participants) == member) {
    throw const GroupProtocolException(
        'the same member on both phones: use a share on one phone only');
  }
  final known = _ids(hello['known'], 4 * maxSpendsPerExchange);
  final theirs = known.toSet();
  final inventory = hello.containsKey('inventory')
      ? intField(hello, 'inventory', 0, 0x7fffffff)
      : null;
  if (inventory != null &&
      (hello['first'] != !first ||
          known.length !=
              (inventory < maxSpendsPerExchange
                  ? inventory
                  : maxSpendsPerExchange))) {
    throw const GroupProtocolException('inconsistent payment inventory');
  }

  Future<void> sendMine() async {
    var sent = 0;
    var index = 0;
    while (index < mine.length && sent < maxSpendsPerExchange) {
      final candidates = <int>[];
      while (index < mine.length && candidates.length < maxSpendsPerExchange) {
        if (!theirs.contains(ids[index])) candidates.add(index);
        index++;
      }
      if (candidates.isEmpty) break;
      // Only a peer with a partial inventory needs to be queried. A
      // legacy peer never receives new message types.
      List<bool>? needed;
      if (inventory != null && inventory > known.length) {
        await link.send({
          't': 'spends-check',
          'ids': [for (final i in candidates) ids[i]]
        });
        final reply = await link.receive();
        final flags = reply['need'];
        if (reply['t'] != 'spends-need' ||
            flags is! List ||
            flags.length != candidates.length ||
            flags.any((v) => v is! bool)) {
          throw const GroupProtocolException('invalid payment query response');
        }
        needed = flags.cast<bool>();
      }
      for (final (i, position) in candidates.indexed) {
        if (needed != null && !needed[i]) continue;
        await sendEnvelope(link, mine[position].record);
        if (++sent == maxSpendsPerExchange) break;
      }
    }
    await link.send({'t': 'spends-done', 'n': sent});
  }

  Future<List<Uint8List>> receiveTheirs() async {
    final received = <Uint8List>[];
    final assembler = EnvelopeAssembler();
    late final all = ids.toSet();
    var remaining = inventory ?? 0;
    var partial = false;
    while (true) {
      final message = await link.receive();
      switch (message['t']) {
        case 'spends-check':
          final query = _ids(message['ids'], maxSpendsPerExchange);
          if (partial ||
              ids.length <= maxSpendsPerExchange ||
              query.isEmpty ||
              query.length > remaining) {
            throw const GroupProtocolException('unexpected payment query');
          }
          remaining -= query.length;
          await link.send({
            't': 'spends-need',
            'need': [for (final id in query) !all.contains(id)]
          });
        case 'spends-done':
          if (partial ||
              intField(message, 'n', 0, maxSpendsPerExchange) !=
                  received.length) {
            throw const GroupProtocolException('missing spends');
          }
          return received;
        case 'part':
          if (received.length == maxSpendsPerExchange) {
            throw const GroupProtocolException('too many spends');
          }
          final record = assembler.add(message);
          partial = record == null;
          if (record != null) received.add(record);
        default:
          throw const GroupProtocolException('expected a spend');
      }
    }
  }

  if (first) {
    await sendMine();
    return receiveTheirs();
  }
  final received = await receiveTheirs();
  await sendMine();
  return received;
}
