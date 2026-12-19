// Opt-in integration test for an empty disposable monerod --regtest chain.
// All identities are temporary. This test never submits a transaction.
import 'dart:convert';
import 'dart:io';

import 'package:monero_multisig/monero_multisig.dart';

import 'payment_contract.dart';

Future<void> main() async {
  final port = int.tryParse(Platform.environment['MONEROD_REGTEST_PORT'] ?? '');
  if (port == null || port <= 0 || port > 65535) {
    throw ArgumentError(
        'Set MONEROD_REGTEST_PORT for a disposable local regtest node');
  }
  final endpoint = Uri(scheme: 'http', host: '127.0.0.1', port: port);
  final connection = NodeConnection(endpoint,
      httpClient: () => HttpClient()..findProxy = (_) => 'DIRECT');

  try {
    await exercisePayment(Network.mainnet, (address, recipient) async {
      Future<Map<String, dynamic>> rpc(String method,
          [Map<String, Object?>? params]) async {
        final reply = await connection.call(NodeRequest(
            route: 'json_rpc',
            body: utf8.encode(jsonEncode({
              'jsonrpc': '2.0',
              'id': '0',
              'method': method,
              if (params != null) 'params': params
            })),
            maxResponseBytes: BigInt.from(1024 * 1024)));
        if (reply.status != 200) {
          throw StateError(
              'Regtest $method failed (HTTP ${reply.status}, ${reply.error ?? 'no transport error'})');
        }
        final body =
            jsonDecode(utf8.decode(reply.body)) as Map<String, dynamic>;
        if (body['error'] != null)
          throw StateError('Regtest RPC rejected $method');
        return body['result'] as Map<String, dynamic>;
      }

      Future<int> height() async =>
          (await rpc('get_block_count'))['count'] as int;
      Future<void> mine(int blocks, String address) async {
        // A single 1,499-block request can exceed the client's per-step
        // deadline. Keep the production timeout and check each batch.
        var expected = await height();
        while (blocks > 0) {
          final batch = blocks > 50 ? 50 : blocks;
          await rpc('generateblocks',
              {'amount_of_blocks': batch, 'wallet_address': address});
          expected += batch;
          if (await height() != expected) {
            throw StateError('Unexpected block count after generateblocks');
          }
          blocks -= batch;
        }
      }

      // monerod regtest uses mainnet address encoding. Only loopback is used.
      const network = Network.mainnet;
      final node = WalletNode(network: network, request: connection.call);
      final start = await height();
      if (start < 1500) await mine(1500 - start, recipient);
      final restoreHeight = await height();
      await mine(1, address);
      await mine(60, recipient);

      return (node, restoreHeight);
    });
  } finally {
    connection.close();
  }
}
