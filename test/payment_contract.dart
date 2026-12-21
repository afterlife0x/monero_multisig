import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:monero_multisig/monero_multisig.dart';

import '../example/ceremony.dart' as demo;

final class TestWalletStorage implements WalletStorage {
  TestWalletStorage(this.directory);
  // One writer per synthetic participant. This test store exercises file
  // replacement and reopening only. It has no cross-process locking.
  final Directory directory;
  File _file(String id) => File.fromUri(directory.uri.resolve(id));
  bool refuseNext = false;
  @override
  Future<Uint8List?> read(String id) async {
    final file = _file(id);
    return await file.exists() ? await file.readAsBytes() : null;
  }

  @override
  Future<bool> compareAndSet(
      String id, Uint8List? expected, Uint8List next) async {
    if (refuseNext) {
      refuseNext = false;
      return false;
    }
    final before = await read(id);
    if (expected == null
        ? before != null
        : before == null || !_same(before, expected)) return false;
    final target = _file(id);
    final temp = File('${target.path}.tmp');
    await temp.writeAsBytes(next, flush: true);
    await temp.rename(target.path);
    return true;
  }
}

bool _same(Uint8List a, Uint8List b) => base64.encode(a) == base64.encode(b);

// A host can fail before send() returns a Future, e.g. after disconnection.
final class _TerminalFailure implements GroupLink {
  _TerminalFailure(this.inner, this.type);
  final demo.MemoryLink inner;
  final String type;
  bool attempted = false;
  @override
  Future<Map<String, Object?>> receive() => inner.receive();
  @override
  Future<void> send(Map<String, Object?> message) {
    if (message['t'] != type) return inner.send(message);
    attempted = true;
    // Simulate a finish queued for delivery just before a local failure.
    if (type == 'finish') inner.output.add(message);
    throw StateError('Transport closed');
  }
}

// Both shares have been exchanged by the time the cosigner reports its
// transaction hash. Drop this last acknowledgement before it is delivered.
final class _DropReport implements GroupLink {
  _DropReport(this.inner);
  final GroupLink inner;
  @override
  Future<Map<String, Object?>> receive() => inner.receive();
  @override
  Future<void> send(Map<String, Object?> message) async {
    if (message['t'] == 'done')
      throw const SocketException('Simulated lost report');
    await inner.send(message);
  }
}

void _check(bool condition, String reason) {
  if (!condition) throw StateError(reason);
}

Future<Object> _attempt(Future<SignedPayment> action) async {
  try {
    return await action;
  } catch (e) {
    return e;
  }
}

Future<void> exercisePayment(Network network,
    Future<(WalletNode, int)> Function(String address, String recipient) fund,
    {bool withObserver = false,
    Future<void> Function(SignedPayment payment, BigInt change,
            List<MultisigWallet> wallets, void Function() refuseObserverWrite)?
        checkChain}) async {
  await MoneroMultisig.initialize(
      libraryPath: Platform.environment['MONERO_MULTISIG_DYLIB']);
  final directory = await Directory.systemTemp.createTemp('multisig-contract-');
  final rng = Random.secure();
  Uint8List key() =>
      Uint8List.fromList(List.generate(32, (_) => rng.nextInt(256)));
  final keyA = key(), keyB = key();
  var a = MultisigVault.fromKey(keyA), b = MultisigVault.fromKey(keyB);
  final observerVault = withObserver ? demo.temporaryVault() : null;
  try {
    Future<(List<MemberRecord>, String)> create({MultisigVault? third}) async {
      final group = await demo.simulate(a, b, observer: third);
      final peer = await b.inspect(group[1]);
      final address = await a.address(group.first,
          network: network,
          confirm: (own) async =>
              peer.complete &&
              peer.fingerprint.join(',') == own.fingerprint.join(','));
      return (group, address);
    }

    final (_, recipient) = await create();
    final (members, address) = await create(third: observerVault);

    final (node, restoreHeight) = await fund(address, recipient);
    final storage = TestWalletStorage(directory);
    MultisigWallet open(
            MultisigVault vault, MemberRecord member, WalletStorage store) =>
        MultisigWallet(
            vault: vault, member: member, network: network, storage: store);
    var proposer = open(a, members.first, storage);
    var signer = open(b, members[1], TestWalletStorage(directory));
    final observerStorage = TestWalletStorage(directory);
    final observer = observerVault == null
        ? null
        : open(observerVault, members[2], observerStorage);
    void reopen() {
      a.close();
      b.close();
      a = MultisigVault.fromKey(keyA);
      b = MultisigVault.fromKey(keyB);
      proposer = open(a, members.first, storage);
      signer = open(b, members[1], TestWalletStorage(directory));
    }

    for (final wallet in [proposer, signer, if (observer != null) observer]) {
      await wallet.initialize(restoreHeight: restoreHeight);
      final report = await wallet.synchronize(node);
      _check(report.wallet.unlocked > BigInt.zero, 'Coinbase unavailable');
    }
    final amount = BigInt.from(1000000000000),
        maxFee = BigInt.from(100000000000);
    final draft = await proposer.prepare(
        node: node,
        destinations: [(address: recipient, amount: amount)],
        signers: [2, 1],
        maxFee: maxFee);
    Future<bool> review(PaymentReview payment) async =>
        payment.network == network &&
        payment.proposer == 1 &&
        payment.fee <= maxFee &&
        payment.destinations.single == (address: recipient, amount: amount) &&
        base64.encode(payment.id) == base64.encode(draft.review.id);
    Future<List<Object>> sign(
        {required bool accept,
        bool interrupt = false,
        bool failAbort = false,
        bool failFinish = false,
        bool lockOnApproval = false,
        BigInt? feeLimit}) async {
      final ab = StreamController<Map<String, Object?>>(),
          ba = StreamController<Map<String, Object?>>();
      final one = demo.MemoryLink(StreamIterator(ba.stream), ab);
      final two = demo.MemoryLink(StreamIterator(ab.stream), ba);
      final finish = _TerminalFailure(one, 'finish');
      final abort = _TerminalFailure(two, 'abort');
      var asked = false;
      try {
        final results = await Future.wait([
          _attempt(proposer.coordinate(draft,
              links: [failFinish ? finish : one],
              maxFee: maxFee,
              authorize: review)),
          _attempt(signer.cosign(
              link: interrupt
                  ? _DropReport(two)
                  : failAbort
                      ? abort
                      : two,
              maxFee: feeLimit ?? maxFee,
              authorize: (payment) async {
                asked = true;
                if (lockOnApproval) b.close();
                return accept && await review(payment);
              })),
        ]).timeout(const Duration(minutes: 1));
        _check(asked == (feeLimit == null), 'Unexpected approval prompt');
        _check(abort.attempted == failAbort && finish.attempted == failFinish,
            'Expected terminal message was not exercised');
        return results;
      } finally {
        await one.input.cancel();
        await two.input.cancel();
        await ab.close();
        await ba.close();
      }
    }

    final overLimit =
        await sign(accept: true, feeLimit: draft.review.fee - BigInt.one);
    _check(overLimit.every((e) => e is GroupProtocolException),
        'Fee policy failed');
    final declined = await sign(accept: false);
    _check(
        declined.every((e) => e is GroupProtocolException), 'Decline failed');
    final locked = await sign(accept: true, lockOnApproval: true);
    _check(locked.first is GroupProtocolException && locked.last is StateError,
        'Approval after locking was not stopped');
    reopen();
    storage.refuseNext = true;
    final conflict = await sign(accept: true, failAbort: true);
    _check(
        conflict.first is WalletConflict &&
            conflict.last is GroupProtocolException,
        'Expected a failed reservation write');
    for (final wallet in [proposer, signer]) {
      _check((await wallet.read()).pending.isEmpty,
          'Expected rollback before signing');
    }
    Future<void> checkPending() async {
      for (final wallet in [proposer, signer]) {
        final state = await wallet.read();
        final pending = state.pending.single;
        _check(
            state.reserved == draft.review.inputsTotal &&
                state.reserved > BigInt.zero &&
                pending.payments == amount &&
                pending.fee == draft.review.fee &&
                _same(pending.id, draft.review.id),
            'Reservation did not survive');
      }
    }

    final interrupted = await sign(accept: true, interrupt: true);
    _check(
        interrupted.first is GroupProtocolException &&
            interrupted.last is SocketException,
        'Expected interruption after exchanging shares');
    reopen();
    await checkPending();
    // The draft stays in memory. A failed retry must not release inputs
    // reserved during the previous, possibly completed, attempt.
    storage.refuseNext = true;
    final failedRetry = await sign(accept: true);
    _check(
        failedRetry.first is WalletConflict &&
            failedRetry.last is GroupProtocolException,
        'Expected a failed retry');
    reopen();
    await checkPending();
    final success = await sign(accept: true, failFinish: true);
    final left = success.first as SignedPayment,
        right = success.last as SignedPayment;
    _check(
        left.hash.length == 32 &&
            left.transaction.isNotEmpty &&
            _same(left.hash, right.hash) &&
            _same(left.transaction, right.transaction),
        'Signers disagree');
    reopen();
    await checkPending();
    if (checkChain != null) {
      await checkChain(left, draft.review.change,
          [proposer, signer, if (observer != null) observer], () {
        observerStorage.refuseNext = true;
      });
      reopen();
      await checkPending();
    }
    print(
        'PASS $network payment, rollback, interruption, reopened reservations and retry');
  } finally {
    a.close();
    b.close();
    observerVault?.close();
    keyA.fillRange(0, keyA.length, 0);
    keyB.fillRange(0, keyB.length, 0);
    await MoneroMultisig.shutdown();
    await directory.delete(recursive: true);
  }
}
