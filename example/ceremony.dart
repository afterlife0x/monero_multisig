import 'dart:async';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:monero_multisig/monero_multisig.dart';

// Simulation only. A host must provide authenticated links, durable storage,
// a native key provider and explicit human approval.
final class MemoryLink implements GroupLink {
  MemoryLink(this.input, this.output);
  final StreamIterator<Map<String, Object?>> input;
  final StreamController<Map<String, Object?>> output;

  @override
  Future<void> send(Map<String, Object?> message) async => output.add(message);
  @override
  Future<Map<String, Object?>> receive() async {
    if (!await input.moveNext()) throw StateError('Link closed');
    return input.current;
  }
}

MultisigVault temporaryVault() {
  final rng = Random.secure();
  final key = Uint8List.fromList(List.generate(32, (_) => rng.nextInt(256)));
  try {
    return MultisigVault.fromKey(key);
  } finally {
    key.fillRange(0, key.length, 0);
  }
}

Future<T> withLink<T>(Future<T> Function(MemoryLink, MemoryLink) run) async {
  final ab = StreamController<Map<String, Object?>>(),
      ba = StreamController<Map<String, Object?>>();
  final one = MemoryLink(StreamIterator(ba.stream), ab);
  final two = MemoryLink(StreamIterator(ab.stream), ba);
  try {
    return await run(one, two).timeout(const Duration(seconds: 30));
  } finally {
    await one.input.cancel();
    await two.input.cancel();
    await ab.close();
    await ba.close();
  }
}

Future<List<MemberRecord>> simulate(MultisigVault a, MultisigVault b,
    {MultisigVault? observer}) async {
  final others = [b, if (observer != null) observer];
  final count = others.length + 1;
  final stages = <int, List<bool>>{};
  final records = <int, MemberRecord>{};
  Future<void> save(MemberRecord record, GroupDescription group) async {
    (stages[group.member] ??= []).add(group.complete);
    records[group.member] = record;
  }

  final leaders = <GroupLink>[], peers = <GroupLink>[];
  Future<void> connect() async {
    if (peers.length < others.length) {
      return withLink((left, right) {
        leaders.add(left);
        peers.add(right);
        return connect();
      });
    }
    await Future.wait([
      a.create(threshold: 2, links: leaders, save: save),
      for (final (i, other) in others.indexed)
        other.join(
            link: peers[i],
            save: save,
            accept: (t, n) async => t == 2 && n == count),
    ]);
  }

  await connect();
  for (var member = 1; member <= count; member++) {
    if (stages[member]?.join(',') != 'false,true')
      throw StateError('Expected two writes');
  }
  return [for (var member = 1; member <= count; member++) records[member]!];
}

Future<void> main() async {
  try {
    await run();
  } finally {
    await MoneroMultisig.shutdown();
  }
}

Future<void> run() async {
  await MoneroMultisig.initialize(
      libraryPath: Platform.environment['MONERO_MULTISIG_DYLIB']);
  final a = temporaryVault(), b = temporaryVault();
  try {
    final records = await simulate(a, b);
    final first = await a.inspect(records.first);
    final second = await b.inspect(records.last);
    if (!first.complete ||
        !second.complete ||
        first.fingerprint.join(',') != second.fingerprint.join(',')) {
      throw StateError('Group not verified');
    }
  } finally {
    a.close();
    b.close();
  }
}
