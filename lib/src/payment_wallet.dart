part of '../monero_multisig.dart';

/// Implement the comparison and write in ONE durable transaction. Compare the
/// complete previous bytes, or require absence when [expected] is null.
/// Namespace the store by application profile. Never silently reset a wallet.
abstract interface class WalletStorage {
  Future<Uint8List?> read(String id);
  Future<bool> compareAndSet(String id, Uint8List? expected, Uint8List next);
}

/// Another writer changed the state, or initialization tried to replace it.
final class WalletConflict implements Exception {
  const WalletConflict();
}

/// A node transport selected by the host for one specific network.
/// The host enforces timeouts, proxy policy and maximum response sizes.
final class WalletNode {
  const WalletNode({required this.network, required this.request, this.login});
  final Network network;
  final FutureOr<NodeResponse> Function(NodeRequest) request;
  final NodeLogin? login;

  // Bridge callbacks must always return a response, even if a host throws.
  Future<NodeResponse> _call(
      NodeRequest input, void Function() checkActive) async {
    try {
      checkActive();
      final result = await request(input);
      final limit = input.maxResponseBytes;
      if (result.status >= 0 &&
          result.status <= 65535 &&
          (limit == null || BigInt.from(result.body.length) <= limit)) {
        return result;
      }
    } catch (_) {
      // Keep exception text from the host out of the bridge.
    }
    return NodeResponse(
        status: 0, body: Uint8List(0), error: 'Node transport failed');
  }
}

typedef PendingPayment = ({Uint8List id, BigInt payments, BigInt fee});
typedef WalletSnapshot = ({
  BigInt? height,
  BigInt total,
  BigInt unlocked,
  BigInt reserved,
  List<PendingPayment> pending
});
typedef WalletSync = ({
  BigInt scanned,
  BigInt rolledBack,
  WalletSnapshot wallet
});

/// Local result of checking the payments supplied by a peer. A watched
/// payment still needs its block scanned before it counts as a spend.
typedef PaymentExchange = ({
  int learned,
  int watching,
  int known,
  int refused,
  WalletSnapshot wallet
});
typedef Destination = ({String address, BigInt amount});

/// Immutable local reconstruction for display before authorization.
/// All monetary values are atomic units. Compare the full destinations.
typedef PaymentReview = ({
  GroupDescription group,
  Network network,
  int proposer,
  Uint8List id,
  List<int> signers,
  List<Destination> destinations,
  BigInt inputsTotal,
  BigInt fee,
  BigInt change
});
typedef AuthorizePayment = Future<bool> Function(PaymentReview payment);

/// Opaque proposal created by this SDK. Do not log or persist proposals.
final class PaymentDraft {
  PaymentDraft._(this._walletId, this._proposal, this.review);
  final String _walletId;
  final Uint8List _proposal;
  final PaymentReview review;
}

/// The host decides whether to broadcast. Other signers may already have it.
typedef SignedPayment = ({Uint8List hash, Uint8List transaction});

void _amount(BigInt value, String name) {
  if (value <= BigInt.zero || value.bitLength > 64)
    throw ArgumentError('Invalid $name');
}

String _walletId(GroupInfo info, Network network) {
  final id = info.transcriptHash
      .map((byte) => byte.toRadixString(16).padLeft(2, '0'))
      .join();
  return 'v1-${network.name}-$id-${info.participant}';
}

WalletSnapshot _snapshotWallet(WalletHandle wallet) {
  final balance = wallet.balance();
  return (
    height: wallet.height(),
    total: balance.total,
    unlocked: balance.unlocked,
    reserved: balance.reserved,
    pending: List<PendingPayment>.unmodifiable(wallet
        .pending()
        .map((p) => (id: _snapshot(p.id), payments: p.payments, fee: p.fee)))
  );
}

final class _WalletOperation {
  _WalletOperation(this.id, this.device, this.keys, this.wallet, this.group,
      this.persistence);
  final String id;
  final DeviceKeysHandle device;
  final GroupKeysHandle keys;
  final WalletHandle wallet;
  final GroupDescription group;
  final SigningPersistence persistence;

  PaymentReview review(Summary summary, int proposer) => (
        group: group,
        network: summary.network,
        proposer: proposer,
        id: _snapshot(summary.id),
        signers: List<int>.unmodifiable(summary.signers),
        destinations: List<Destination>.unmodifiable(summary.payments
            .map((p) => (address: p.address, amount: p.amount))),
        inputsTotal: summary.inputsTotal,
        fee: summary.fee,
        change: summary.change
      );

  SignedPayment take(SignedTransaction signed) {
    try {
      persistence.checkActive();
      return (
        hash: _snapshot(signed.hash()),
        transaction: _snapshot(signed.toBytes())
      );
    } finally {
      signed.dispose();
    }
  }
}

/// Access one member's sealed wallet. Each operation reads the latest record
/// and releases its native handles before completing. The vault serializes
/// ownership by refusing overlapping calls.
final class MultisigWallet {
  MultisigWallet(
      {required MultisigVault vault,
      required MemberRecord member,
      required this.network,
      required WalletStorage storage})
      : _vault = vault,
        _member = member,
        _storage = storage;

  final MultisigVault _vault;
  final MemberRecord _member;
  final WalletStorage _storage;
  final Network network;

  void _active() {
    if (_vault._closed) throw StateError('Vault closed');
  }

  void _checkNode(WalletNode node) {
    if (node.network != network) throw ArgumentError('Wrong node network');
  }

  Future<T> _run<T>(FutureOr<T> Function(_WalletOperation operation) action,
          {int? initializeAt}) =>
      _vault._run(() => _vault._open(_member, (device, keys) async {
            _active();
            final group = _vault._describe(keys, _member);
            if (!group.complete) throw StateError('Group is incomplete');
            final id = _walletId(keys.info(), network);
            final stored = await _storage.read(id);
            _active();
            Uint8List? expected = stored == null ? null : _snapshot(stored);
            final WalletHandle wallet;
            if (initializeAt != null) {
              if (expected != null) throw const WalletConflict();
              wallet = await WalletHandle.newInstance(
                  keys: keys, restoreHeight: BigInt.from(initializeAt));
            } else {
              if (expected == null)
                throw StateError('Wallet record is missing');
              wallet = await openWallet(
                  key: _vault._key, keys: keys, record: expected);
            }
            try {
              Future<void> save() async {
                _active();
                final next = _snapshot(
                    await sealWallet(key: _vault._key, wallet: wallet));
                _active();
                if (!await _storage.compareAndSet(id, expected, next))
                  throw const WalletConflict();
                expected = next;
                _active();
              }

              _active();
              if (initializeAt != null) await save();
              final result = await action(_WalletOperation(
                  id,
                  device,
                  keys,
                  wallet,
                  group,
                  SigningPersistence(save: save, checkActive: _active)));
              _active();
              return result;
            } finally {
              wallet.dispose();
            }
          }));

  /// Only for a newly created or explicitly restored member.
  Future<WalletSnapshot> initialize({required int restoreHeight}) async {
    if (restoreHeight < 0) throw ArgumentError('Invalid restore height');
    return _run((op) => _snapshotWallet(op.wallet),
        initializeAt: restoreHeight);
  }

  Future<WalletSnapshot> read() => _run((op) => _snapshotWallet(op.wallet));

  /// Save a successful scan, including any reorganization, before returning.
  /// A failed scan leaves the previous durable state in place.
  Future<WalletSync> synchronize(WalletNode node) => _run((op) async {
        _checkNode(node);
        final SyncReport report;
        try {
          report = await op.wallet.sync_(
              node: (input) => node._call(input, _active), login: node.login);
        } on MultisigError {
          _active();
          rethrow;
        }
        await op.persistence.save();
        return (
          scanned: report.scanned,
          rolledBack: report.rolledBack,
          wallet: _snapshotWallet(op.wallet)
        );
      });

  /// Reconcile confirmed payments with another member, including payments
  /// this device did not sign. Use authenticated, confidential links for
  /// [spendsPurpose] with exactly one endpoint setting [first] to true.
  /// Synchronize both wallets first and close both links on failure.
  /// Each member verifies and commits its own results independently.
  Future<PaymentExchange> exchangePayments({
    required WalletNode node,
    required GroupLink link,
    required bool first,
  }) =>
      _run((op) async {
        _checkNode(node);
        final records = await exchangeSpends(
            keys: op.keys,
            wallet: op.wallet,
            link: link,
            first: first,
            checkActive: _active);
        _active();
        if (records.isEmpty) {
          return (
            learned: 0,
            watching: 0,
            known: 0,
            refused: 0,
            wallet: _snapshotWallet(op.wallet)
          );
        }
        final LearnReport report;
        try {
          report = await op.wallet.learnSpends(
              records: records,
              node: (input) => node._call(input, _active),
              login: node.login);
        } on MultisigError {
          _active();
          rethrow;
        }
        if (report.learned != 0 || report.watching != 0) {
          await op.persistence.save();
        }
        return (
          learned: report.learned,
          watching: report.watching,
          known: report.known,
          refused: report.refused,
          wallet: _snapshotWallet(op.wallet)
        );
      });

  /// Build a payment with one signer per threshold slot including this member.
  /// The host must review and authorize it separately in [coordinate].
  Future<PaymentDraft> prepare(
      {required WalletNode node,
      required List<Destination> destinations,
      required List<int> signers,
      required BigInt maxFee,
      Priority priority = Priority.normal}) async {
    _checkNode(node);
    _amount(maxFee, 'fee limit');
    final recipients = List<Destination>.unmodifiable(destinations);
    if (recipients.isEmpty) throw ArgumentError('Missing destination');
    var total = BigInt.zero;
    for (final item in recipients) {
      _amount(item.amount, 'amount');
      total += item.amount;
      if (item.address.trim().isEmpty || total.bitLength > 64)
        throw ArgumentError('Invalid payment');
    }
    final participants = List<int>.of(signers)..sort();
    return _run((op) async {
      final group = op.group;
      if (participants.length != group.threshold ||
          participants.toSet().length != group.threshold ||
          !participants.contains(group.member) ||
          participants.first < 1 ||
          participants.last > group.participants)
        throw ArgumentError('Invalid signers');
      final proposal = await propose(
          wallet: op.wallet,
          keys: op.keys,
          node: (input) => node._call(input, _active),
          login: node.login,
          network: network,
          signers: participants,
          payments: [
            for (final item in recipients)
              Payment(address: item.address, amount: item.amount)
          ],
          priority: priority,
          maxFee: maxFee);
      final summary = await summarize(keys: op.keys, proposal: proposal);
      if (summary.network != network || summary.fee > maxFee)
        throw StateError('Unexpected proposal');
      return PaymentDraft._(
          op.id, _snapshot(proposal), op.review(summary, group.member));
    });
  }

  /// Ask the owner about the locally reconstructed payment before sending
  /// the proposal. Closing the vault invalidates a late approval.
  Future<SignedPayment> coordinate(PaymentDraft draft,
      {required List<GroupLink> links,
      required BigInt maxFee,
      required AuthorizePayment authorize}) async {
    final peers = List<GroupLink>.unmodifiable(links);
    return _run((op) async {
      try {
        _amount(maxFee, 'fee limit');
        if (draft._walletId != op.id ||
            peers.length != op.group.threshold - 1) {
          throw ArgumentError('Wrong wallet or signer count');
        }
        final summary =
            await summarize(keys: op.keys, proposal: draft._proposal);
        _active();
        if (summary.network != network ||
            summary.fee > maxFee ||
            !constantTimeEqual(summary.id, draft.review.id)) {
          throw const GroupProtocolException('proposal outside payment policy');
        }
        if (!await authorize(op.review(summary, op.group.member))) {
          throw const GroupProtocolException('declined');
        }
        _active();
      } catch (error) {
        await abortAll(peers, error);
        rethrow;
      }
      return op.take(await coordinateSigning(
          device: op.device,
          keys: op.keys,
          wallet: op.wallet,
          proposal: draft._proposal,
          network: network,
          links: peers,
          persistence: op.persistence));
    });
  }

  /// Sign as an invited member. The local fee ceiling and network are checked
  /// before authorization. The owner sees a read-only local reconstruction.
  Future<SignedPayment> cosign(
      {required GroupLink link,
      required BigInt maxFee,
      required AuthorizePayment authorize}) async {
    _amount(maxFee, 'fee limit');
    return _run((op) async => op.take(await joinSigning(
        device: op.device,
        keys: op.keys,
        wallet: op.wallet,
        link: link,
        network: network,
        maxFee: maxFee,
        persistence: op.persistence,
        accept: (request) async {
          _active();
          final accepted =
              await authorize(op.review(request.summary, request.proposer));
          _active();
          return accepted;
        })));
  }
}
