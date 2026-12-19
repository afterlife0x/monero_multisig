import 'package:monero_multisig/monero_multisig.dart';

import '../example/ceremony.dart' as demo;
import 'payment_contract.dart';
import 'synthetic_node.dart';

Future<void> main() async {
  late SyntheticNode node;
  await exercisePayment(
      Network.stagenet,
      (address, _) async {
        node = await SyntheticNode.load(address);
        return (node.transport, node.start);
      },
      withObserver: true,
      checkChain: (payment, change, wallets, refuseObserverWrite) async {
        final replaceTip = await node.include(payment);
        final observer = wallets[2];
        await observer.synchronize(node.transport);
        for (final wallet in wallets.take(2)) {
          final sync = await wallet.synchronize(node.transport);
          if (sync.scanned != BigInt.one || sync.rolledBack != BigInt.zero)
            throw StateError('Expected one new block');
        }
        Future<List<PaymentExchange>> reconcile() =>
            demo.withLink((a, b) => Future.wait([
                  wallets.first.exchangePayments(
                      node: node.transport, link: a, first: true),
                  observer.exchangePayments(
                      node: node.transport, link: b, first: false)
                ]));
        final before = await observer.read();
        refuseObserverWrite();
        try {
          await reconcile();
          throw StateError('Expected observer storage conflict');
        } on WalletConflict {
          if ((await observer.read()).total != before.total) {
            throw StateError('Conflicting exchange changed stored balance');
          }
        }
        final result = await reconcile();
        if (result.last.learned != 1 ||
            result.last.refused != 0 ||
            result.last.wallet.total != change) {
          throw StateError('Observer did not reconcile the confirmed payment');
        }
        final repeat = await reconcile();
        if (repeat
            .any((r) => r.learned + r.known + r.watching + r.refused != 0)) {
          throw StateError('Repeated exchange duplicated a record');
        }
        for (final wallet in wallets) {
          final stored = await wallet.read();
          if (stored.pending.isNotEmpty ||
              stored.reserved != BigInt.zero ||
              stored.total != change ||
              stored.unlocked != BigInt.zero) {
            throw StateError('Confirmation did not leave only locked change');
          }
        }
        print('PASS 2 of 3 payment exchange and duplicate suppression');
        replaceTip();
        for (final wallet in wallets) {
          final sync = await wallet.synchronize(node.transport);
          if (sync.rolledBack != BigInt.one ||
              sync.scanned != BigInt.one ||
              sync.wallet.total != sync.wallet.reserved ||
              sync.wallet.pending.length != 1 ||
              sync.wallet.reserved <= BigInt.zero ||
              sync.wallet.unlocked != BigInt.zero) {
            throw StateError(
                'Unexpected balance after one-block reorganization');
          }
          final repeat = await wallet.synchronize(node.transport);
          if (repeat.scanned != BigInt.zero ||
              repeat.rolledBack != BigInt.zero) {
            throw StateError('Repeated sync changed tip');
          }
        }
        print(
            'PASS synthetic confirmation, locked change and one-block reorganization');
      });
}
