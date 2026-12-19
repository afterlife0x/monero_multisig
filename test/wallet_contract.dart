import 'dart:async';
import 'dart:typed_data';

import 'package:monero_multisig/monero_multisig.dart';
import 'package:monero_multisig/src/group/reservation.dart';

import '../example/ceremony.dart' as demo;
import '../example/wallet.dart';

void _check(bool value, String reason) {
  if (!value) throw StateError(reason);
}

Future<T> _throws<T>(Future<Object?> action) async {
  try {
    await action;
  } catch (e) {
    if (e is T) return e as T;
    rethrow;
  }
  throw StateError('Expected $T');
}

Future<void> _reservations() async {
  for (final mode in ['cancel', 'pending', 'sent', 'saveFailure', 'lock']) {
    final events = <String>[];
    var active = true;
    final reservation = SigningReservation(
        SigningPersistence(checkActive: () {
          if (!active) throw StateError('Closed');
        }, save: () async {
          events.add('save');
          if (mode == 'saveFailure') throw const WalletConflict();
        }),
        alreadyPending: mode == 'pending', release: () async {
      events.add('release');
      return true;
    });
    if (mode == 'saveFailure') {
      await _throws<WalletConflict>(reservation.checkpoint());
    } else {
      await reservation.checkpoint();
      if (mode == 'sent') reservation.retain();
      if (mode == 'lock') {
        active = false;
        await _throws<StateError>(Future<void>.sync(reservation.retain));
      }
    }
    await reservation.rollback();
    await reservation.rollback();
    final expected = switch (mode) {
      'sent' || 'pending' => 'save',
      'saveFailure' => 'save,release',
      _ => 'save,release,save'
    };
    _check(
        events.join(',') == expected, 'Unexpected reservation sequence $mode');
  }
}

Future<void> checkWalletContract() async {
  await _reservations();
  final key = Uint8List.fromList(List.generate(32, (i) => i));
  final a = MultisigVault.fromKey(key),
      other = MultisigVault.fromKey(key),
      b = demo.temporaryVault();
  key.fillRange(0, key.length, 0);
  final storage = MemoryStorage();
  const node = WalletNode(network: Network.stagenet, request: emptyChain);
  try {
    await _throws<StateError>(MoneroMultisig.shutdown());
    final group = await demo.simulate(a, b);
    final member = group.first;
    MultisigWallet open(MultisigVault vault, MemberRecord member) =>
        MultisigWallet(
            vault: vault,
            member: member,
            network: Network.stagenet,
            storage: storage);
    final wallet = open(a, member);
    await _throws<StateError>(wallet.read());
    await _throws<ArgumentError>(wallet.initialize(restoreHeight: -1));
    await _throws<StateError>(open(
        a,
        MemberRecord(
            device: member.device,
            group: member.group,
            commits: const {})).initialize(restoreHeight: 80));
    final initial = await wallet.initialize(restoreHeight: 80);
    _check(initial.height == null && initial.total == BigInt.zero,
        'Invalid initial state');
    await _throws<WalletConflict>(wallet.initialize(restoreHeight: 80));
    final saved = storage.records.values.single;
    final wrong = WalletNode(
        network: Network.mainnet,
        request: (_) => throw StateError('unexpected RPC'));
    await _throws<ArgumentError>(wallet.synchronize(wrong));
    final offline = WalletNode(
        network: Network.stagenet, request: (_) => throw StateError('offline'));
    final error = await _throws<MultisigError>(wallet.synchronize(offline));
    _check(
        error.kind == ErrorKind.node &&
            identical(saved, storage.records.values.single),
        'An unsuccessful sync changed storage');
    final result = await wallet.synchronize(node);
    _check(
        result.scanned == BigInt.zero &&
            result.rolledBack == BigInt.zero &&
            !identical(saved, storage.records.values.single),
        'Successful sync was not saved');

    final blocked = Completer<void>(), resume = Completer<void>();
    final waiting = WalletNode(
        network: Network.stagenet,
        request: (r) async {
          if (!blocked.isCompleted) blocked.complete();
          await resume.future;
          return emptyChain(r);
        });
    final first = wallet.synchronize(waiting);
    await blocked.future.timeout(const Duration(seconds: 5));
    await _throws<StateError>(wallet.read());
    await open(other, member).synchronize(node);
    final winner = storage.records.values.single;
    resume.complete();
    await _throws<WalletConflict>(first);
    _check(identical(winner, storage.records.values.single),
        'Stale writer overwrote newer state');
    await wallet.read();

    final invalid = <(List<int>, BigInt)>[
      ([1, 1], BigInt.one),
      ([1, 65538], BigInt.one),
      ([1, 2], BigInt.zero),
      ([1, 2], BigInt.one << 64)
    ];
    for (final (signers, amount) in invalid) {
      await _throws<ArgumentError>(wallet.prepare(
          node: node,
          destinations: [(address: 'synthetic', amount: amount)],
          signers: signers,
          maxFee: BigInt.one));
    }
    final otherGroup = await demo.simulate(a, b);
    final second = open(a, otherGroup.first);
    await second.initialize(restoreHeight: 80);
    _check(storage.records.length == 2, 'Group namespace collision');
    storage.records[storage.records.keys.last] = winner;
    final mismatch = await _throws<MultisigError>(second.read());
    _check(mismatch.kind == ErrorKind.badInput, 'Wrong group error');

    final started = Completer<void>(), finish = Completer<void>();
    final closing = wallet.synchronize(WalletNode(
        network: Network.stagenet,
        request: (r) async {
          if (!started.isCompleted) started.complete();
          await finish.future;
          return emptyChain(r);
        }));
    await started.future.timeout(const Duration(seconds: 5));
    a.close();
    finish.complete();
    await _throws<StateError>(closing);
    _check(identical(winner, storage.records.values.first),
        'Closed operation wrote its result');
  } finally {
    a.close();
    other.close();
    b.close();
  }
  print(
      'PASS wallet storage, synchronization, reservation and lifecycle contracts');
}
