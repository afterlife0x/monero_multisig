import 'dart:async';
import 'dart:io';

import 'package:monero_multisig/monero_multisig.dart';

import '../example/ceremony.dart' as demo;
import 'node_contract.dart';
import 'spends_contract.dart';
import 'wallet_contract.dart';

Future<void> refuses<T>(Future<Object> operation) async {
  try {
    await operation;
  } catch (e) {
    if (e is T) return;
    rethrow;
  }
  throw StateError('Expected failure');
}

Future<void> main() async {
  try {
    await run();
  } finally {
    await MoneroMultisig.shutdown();
  }
}

Future<void> run() async {
  await checkNodeContract();
  await checkSpendExchange();
  final path = Platform.environment['MONERO_MULTISIG_DYLIB']!;
  await Future.wait([
    MoneroMultisig.initialize(libraryPath: path),
    MoneroMultisig.initialize()
  ]);
  await checkWalletContract();
  final a = demo.temporaryVault(),
      b = demo.temporaryVault(),
      replacement = demo.temporaryVault();
  try {
    final records = await demo.simulate(a, b);
    final first = records.first;
    final peer = await b.inspect(records.last);
    final own = await a.inspect(first);
    if (!own.complete ||
        !peer.complete ||
        own.fingerprint.join(',') != peer.fingerprint.join(',')) {
      throw StateError('Agreement failed');
    }
    await refuses<MultisigError>(b.inspect(first));
    final partial =
        MemberRecord(device: first.device, group: first.group, commits: {});
    await refuses<StateError>(a.address(partial,
        network: Network.stagenet,
        confirm: (_) async => throw ArgumentError('Incomplete group')));
    final ab = StreamController<Map<String, Object?>>(),
        ba = StreamController<Map<String, Object?>>();
    final one = demo.MemoryLink(StreamIterator(ba.stream), ab);
    final two = demo.MemoryLink(StreamIterator(ab.stream), ba);
    try {
      final saved = <int>{};
      Future<void> persist(MemberRecord record, GroupDescription group) async {
        if (!group.complete) throw StateError('Expected all commitments');
        saved.add(group.member);
      }

      final updated = await Future.wait([
        a.complete(partial, link: one, save: persist),
        b.complete(records.last, link: two, save: persist),
      ]).timeout(const Duration(seconds: 10));
      if (saved.length != 2 || !(await a.inspect(updated.first)).complete) {
        throw StateError('Failed to resume commitment exchange');
      }
    } finally {
      await one.input.cancel();
      await two.input.cancel();
      await ab.close();
      await ba.close();
    }
    await refuses<StateError>(a.address(first,
        network: Network.stagenet, confirm: (_) async => false));
    final address = await a.address(first,
        network: Network.stagenet,
        confirm: (group) async =>
            group.fingerprint.join(',') == peer.fingerprint.join(','));
    const passphrase = 'synthetic local backup test only';
    final file = await a.backup(first,
        passphrase: passphrase,
        network: Network.stagenet,
        restoreHeight: 123,
        name: 'Example');
    final result = await replacement.restore(file, passphrase: passphrase);
    if (result.name != 'Example' ||
        result.restoreHeight != 123 ||
        result.network != Network.stagenet) {
      throw StateError('Backup metadata differs');
    }
    final restored = result.record;
    final restoredAddress = await replacement.address(restored,
        network: Network.stagenet,
        confirm: (group) async =>
            group.fingerprint.join(',') == peer.fingerprint.join(','));
    if (address != restoredAddress)
      throw StateError('Restored address differs');
    final inFlight = a.inspect(first);
    await refuses<StateError>(a.inspect(first));
    a.close();
    await inFlight;
    await refuses<StateError>(a.inspect(first));
  } finally {
    a.close();
    b.close();
    replacement.close();
  }
  print('PASS multisig SDK contracts');
}
