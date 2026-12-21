import 'dart:typed_data';

import '../rust/api/ceremony.dart';
import '../rust/api/wallet.dart';
import 'link.dart';
import 'spend_exchange.dart';

export 'spend_exchange.dart' show maxSpendsPerExchange;

/// The `cake_nearby` purpose of telling another member about the group's
/// payments.
const spendsPurpose = 'monero.multisig.spends/1';

/// Two members of a group tell each other the group's payments the other has
/// not seen: a member that was not among a payment's signers never learns
/// it otherwise, and keeps counting the outputs it spent.
///
/// Each side sends the ids of the payments it knows, then the records the
/// other lacks, in turn: the side with [first] sends first, so neither side's
/// queue fills while the other is not reading.
///
/// Returns the records received. Nothing in them is trusted:
/// `MultisigStore.learnSpends` (or [WalletHandle.learnSpends]) checks each
/// against the chain and this wallet before recording it. The exchange only
/// refuses a phone of another group, and the same member on both phones (a
/// backup restored on a second phone while the first is still in use).
Future<List<Uint8List>> exchangeSpends({
  required GroupKeysHandle keys,
  required WalletHandle wallet,
  required GroupLink link,
  required bool first,
  void Function()? checkActive,
}) {
  checkActive?.call();
  final info = keys.info();
  return exchangeSpendRecords(
    group: info.transcriptHash,
    member: info.participant,
    participants: info.participants,
    mine: wallet.spendRecords(),
    link: checkActive == null ? link : _ActiveLink(link, checkActive),
    first: first,
  );
}

final class _ActiveLink implements GroupLink {
  _ActiveLink(this.inner, this.check);
  final GroupLink inner;
  final void Function() check;
  @override
  Future<void> send(Map<String, Object?> message) {
    check();
    return inner.send(message);
  }

  @override
  Future<Map<String, Object?>> receive() async {
    check();
    final message = await inner.receive();
    check();
    return message;
  }
}
