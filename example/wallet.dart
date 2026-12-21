import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:monero_multisig/monero_multisig.dart';

import 'ceremony.dart' as demo;

/// Demonstration for one isolate only. A production host must atomically
/// compare and persist inside a durable database transaction.
final class MemoryStorage implements WalletStorage {
  final records = <String, Uint8List>{};
  @override
  Future<Uint8List?> read(String id) async => records[id];
  @override
  Future<bool> compareAndSet(
      String id, Uint8List? expected, Uint8List next) async {
    final current = records[id];
    if (current == null || expected == null) {
      if (current != expected) return false;
    } else {
      if (current.length != expected.length) return false;
      for (var i = 0; i < current.length; i++) {
        if (current[i] != expected[i]) return false;
      }
    }
    records[id] = next;
    return true;
  }
}

/// Minimal offline fixture. At height 80 the next block to scan is 80.
/// No transactions, funds or actual node are involved.
NodeResponse emptyChain(NodeRequest request) {
  final body = switch (request.route) {
    'json_rpc' => '[]',
    'get_height' => '{"height":80,"status":"OK"}',
    _ => throw StateError('Unexpected RPC route'),
  };
  return NodeResponse(status: 200, body: utf8.encode(body));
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
  final left = demo.temporaryVault(), right = demo.temporaryVault();
  try {
    final members = await demo.simulate(left, right);
    final storage = MemoryStorage();
    final wallet = MultisigWallet(
        vault: left,
        member: members.first,
        network: Network.stagenet,
        storage: storage);
    await wallet.initialize(restoreHeight: 80);
    final result = await wallet.synchronize(
        const WalletNode(network: Network.stagenet, request: emptyChain));
    if (result.scanned != BigInt.zero || result.wallet.total != BigInt.zero) {
      throw StateError('Expected an empty wallet');
    }
    final reopened = MultisigWallet(
        vault: left,
        member: members.first,
        network: Network.stagenet,
        storage: storage);
    if ((await reopened.read()).pending.isNotEmpty)
      throw StateError('Unexpected pending payment');
  } finally {
    left.close();
    right.close();
  }
}
