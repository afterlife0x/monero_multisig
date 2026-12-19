import 'dart:convert';
import 'dart:typed_data';

import 'package:monero_multisig/advanced.dart';
import 'package:monero_multisig/src/group/spend_exchange.dart';

import '../example/ceremony.dart' as demo;

final class _Frame implements GroupLink {
  _Frame(this.link, {this.legacy = false});
  final GroupLink link;
  final bool legacy;
  int queries = 0;
  @override
  Future<void> send(Map<String, Object?> message) async {
    if (legacy && message['t'] == 'spends') {
      message = Map.of(message)
        ..remove('inventory')
        ..remove('first');
    }
    if (message['t'] == 'spends-check') queries++;
    // Same envelope budget as the Flutter Nearby adapter, including
    // authentication tag and outer base64 encoding.
    final payload = utf8.encode(jsonEncode(message));
    final boxed = base64.encode(Uint8List(payload.length + 16));
    final bytes =
        utf8.encode(jsonEncode({'t': 'box', 'n': 4294967295, 'd': boxed}));
    if (bytes.length > 6144) throw StateError('Payment frame over budget');
    await link.send(message);
  }

  @override
  Future<Map<String, Object?>> receive() => link.receive();
}

KnownSpend _item(int value) {
  final id = Uint8List(32);
  ByteData.sublistView(id).setUint32(0, value);
  return KnownSpend(proposalId: id, record: Uint8List.fromList(id));
}

Future<void> checkSpendExchange() async {
  final group = Uint8List(transcriptHashLength);
  Future<(List<int>, List<int>)> run(List<int> a, List<int> b,
          {bool legacy = false}) =>
      demo.withLink((left, right) async {
        final one = _Frame(left), two = _Frame(right, legacy: legacy);
        final received = await Future.wait([
          exchangeSpendRecords(
              group: group,
              member: 1,
              participants: 3,
              mine: a.map(_item).toList(),
              link: one,
              first: true),
          exchangeSpendRecords(
              group: group,
              member: 3,
              participants: 3,
              mine: b.map(_item).toList(),
              link: two,
              first: false)
        ]);
        if (legacy && one.queries + two.queries != 0)
          throw StateError('Unexpected legacy probe');
        List<int> decode(List<Uint8List> values) => [
              for (final item in values) ByteData.sublistView(item).getUint32(0)
            ];
        return (decode(received.first), decode(received.last));
      });

  final common = List.generate(512, (i) => i);
  final a = [...common, for (int i = 512; i < 650; i++) i];
  final b = [...common, for (int i = 650; i < 787; i++) i];
  for (final expected in [(64, 64), (64, 64), (9, 10), (0, 0)]) {
    final (fromB, fromA) = await run(a, b);
    if ((fromB.length, fromA.length) != expected ||
        fromB.any(a.contains) ||
        fromA.any(b.contains)) {
      throw StateError('Exchange did not progress beyond recent records');
    }
    a.addAll(fromB);
    b.addAll(fromA);
  }
  if (a.toSet().length != 787 || b.toSet().length != 787)
    throw StateError('Incomplete history');
  final (left, right) = await run([1, 2], [2, 3], legacy: true);
  if (left.single != 3 || right.single != 1)
    throw StateError('Legacy exchange failed');
  print(
      'PASS 787 payment IDs, bounded frames, bidirectional convergence and legacy greeting');
}
