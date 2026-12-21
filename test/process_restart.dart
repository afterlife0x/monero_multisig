// Controlled process exit with a completed signature and no final report.
// All material is synthetic. Only encrypted records and public test metadata
// cross the restart on disk. No draft or transaction is serialized here.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:monero_multisig/monero_multisig.dart';

import '../example/ceremony.dart' as demo;
import 'payment_contract.dart' show TestWalletStorage;
import 'synthetic_node.dart';

const _interrupted = 73;

final class _ExitBeforeReport implements GroupLink {
  _ExitBeforeReport(this.link);
  final GroupLink link;

  @override
  Future<Map<String, Object?>> receive() => link.receive();

  @override
  Future<void> send(Map<String, Object?> message) {
    // Exit without unwinding the Dart stack or running SDK shutdown.
    if (message['t'] == 'done') exit(_interrupted);
    return link.send(message);
  }
}

Future<void> _sign() async {
  final bytes = await stdin.fold(BytesBuilder(), (out, data) => out..add(data));
  final keys = bytes.takeBytes();
  if (keys.length != 64 || !Directory.current.listSync().isEmpty) {
    throw StateError('Expected test input and an empty working directory');
  }
  await MoneroMultisig.initialize(
      libraryPath: Platform.environment['MONERO_MULTISIG_DYLIB']);
  final a = MultisigVault.fromKey(Uint8List.sublistView(keys, 0, 32));
  final b = MultisigVault.fromKey(Uint8List.sublistView(keys, 32));
  keys.fillRange(0, keys.length, 0);
  final members = await demo.simulate(a, b);
  final payee = await demo.simulate(a, b);
  Future<String> address(MemberRecord record) =>
      a.address(record, network: Network.stagenet, confirm: (_) async => true);
  final destination = await address(payee.first);
  final node = await SyntheticNode.load(await address(members.first));
  final store = TestWalletStorage(Directory.current);
  final wallets = [
    for (final (i, vault) in [a, b].indexed)
      MultisigWallet(
          vault: vault,
          member: members[i],
          network: Network.stagenet,
          storage: store)
  ];
  for (final wallet in wallets) {
    await wallet.initialize(restoreHeight: node.start);
    await wallet.synchronize(node.transport);
  }

  final amount = BigInt.from(1000000000000), maxFee = BigInt.from(100000000000);
  final draft = await wallets.first.prepare(
      node: node.transport,
      destinations: [(address: destination, amount: amount)],
      signers: [1, 2],
      maxFee: maxFee);
  final id = base64.encode(draft.review.id);
  await File('restart.json').writeAsString(
      jsonEncode({
        'id': id,
        'amount': amount.toString(),
        'reserved': draft.review.inputsTotal.toString(),
        'fee': draft.review.fee.toString(),
        'members': [
          for (final member in members)
            {
              'device': base64.encode(member.device),
              'group': base64.encode(member.group),
              'commits': {
                for (final entry in member.commits.entries)
                  entry.key.toString(): base64.encode(entry.value)
              }
            }
        ]
      }),
      flush: true);
  Future<bool> review(PaymentReview value) async =>
      base64.encode(value.id) == id &&
      value.fee <= maxFee &&
      value.destinations.single == (address: destination, amount: amount);
  final ab = StreamController<Map<String, Object?>>(),
      ba = StreamController<Map<String, Object?>>();
  final one = demo.MemoryLink(StreamIterator(ba.stream), ab);
  final two = demo.MemoryLink(StreamIterator(ab.stream), ba);
  await Future.wait([
    wallets.first
        .coordinate(draft, links: [one], maxFee: maxFee, authorize: review),
    wallets.last
        .cosign(link: _ExitBeforeReport(two), maxFee: maxFee, authorize: review)
  ], eagerError: true);
  throw StateError('Expected an abrupt exit');
}

Future<void> _recover(Directory directory, Uint8List keys) async {
  final file = File.fromUri(directory.uri.resolve('restart.json'));
  final expected =
      jsonDecode(await file.readAsString()) as Map<String, dynamic>;
  final members = expected['members'] as List;
  if (members.length != 2) throw StateError('Missing member');
  await MoneroMultisig.initialize(
      libraryPath: Platform.environment['MONERO_MULTISIG_DYLIB']);
  try {
    for (final (i, record) in members.indexed) {
      final vault = MultisigVault.fromKey(
          Uint8List.sublistView(keys, 32 * i, 32 * (i + 1)));
      try {
        final member = MemberRecord(
            device: base64.decode(record['device'] as String),
            group: base64.decode(record['group'] as String),
            commits: (record['commits'] as Map<String, dynamic>).map(
                (k, v) => MapEntry(int.parse(k), base64.decode(v as String))));
        final wallet = MultisigWallet(
            vault: vault,
            member: member,
            network: Network.stagenet,
            storage: TestWalletStorage(directory));
        final state = await wallet.read();
        final pending = state.pending.single;
        if (base64.encode(pending.id) != expected['id'] ||
            pending.payments.toString() != expected['amount'] ||
            pending.fee.toString() != expected['fee'] ||
            state.reserved.toString() != expected['reserved'] ||
            state.reserved <= BigInt.zero ||
            state.unlocked != BigInt.zero) {
          throw StateError('Lost reservation after process exit');
        }
      } finally {
        vault.close();
      }
    }
  } finally {
    await MoneroMultisig.shutdown();
  }
}

Future<void> main(List<String> args) async {
  if (args.length == 1 && args.first == '--sign') return _sign();
  final rng = Random.secure();
  final keys = Uint8List.fromList(List.generate(64, (_) => rng.nextInt(256)));
  final directory = await Directory.systemTemp.createTemp('multisig-restart-');
  try {
    final script = Platform.script.toFilePath();
    final process = await Process.start(Platform.resolvedExecutable,
        [if (script.endsWith('.dart')) script, '--sign'],
        workingDirectory: directory.path);
    final output = process.stdout.drain<void>();
    final errors = stderr.addStream(process.stderr);
    process.stdin.add(keys);
    await process.stdin.close();
    final status = await process.exitCode.timeout(const Duration(minutes: 1),
        onTimeout: () async {
      process.kill();
      return process.exitCode;
    });
    await Future.wait([output, errors]);
    if (status != _interrupted)
      throw StateError('Unexpected test process exit ($status)');
    await _recover(directory, keys);
    print('PASS both sealed reservations after abrupt signing process exit');
  } finally {
    keys.fillRange(0, keys.length, 0);
    await directory.delete(recursive: true);
  }
}
