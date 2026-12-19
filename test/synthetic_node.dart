// In-process node for the SDK payment contract. Uses unmined test blocks.
// Never connects to a network, submits payments or handles user wallet data.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:monero_multisig/monero_multisig.dart';

Uint8List _hex(String text) => Uint8List.fromList([
      for (var i = 0; i < text.length; i += 2)
        int.parse(text.substring(i, i + 2), radix: 16),
    ]);

final class _Block {
  _Block(String row) {
    final fields = row.split(' ');
    key = _hex(fields[0]);
    mask = _hex(fields[1]);
    txid = _hex(fields[2]);
    hash = fields[3];
    blob = fields[4];
  }
  late final Uint8List key, mask, txid;
  late final String hash, blob;
  _Fields? transaction;
  int outputs = 0;

  _Fields entry() => {
        'block': _bytes(_hex(blob)),
        if (transaction != null) 'txs': _objects([transaction!])
      };

  _Fields indices(int height) => {
        'indices': _objects([
          {
            'indices': [0x80 | 5, ..._length(1), ..._u64(height)]
          },
          if (outputs > 0)
            {
              'indices': [
                0x80 | 5,
                ..._length(outputs),
                for (var i = 1; i <= outputs; i++) ..._u64(height + i)
              ]
            }
        ])
      };
}

// Minimal subset of portable storage for the pinned SDK's test requests.
typedef _Fields = Map<String, List<int>>;
Uint8List _u64(int n) =>
    (ByteData(8)..setUint64(0, n, Endian.little)).buffer.asUint8List();
List<int> _length(int n) {
  final tag = n < 64
      ? 0
      : n < 16384
          ? 1
          : 2;
  return _u64(n << 2 | tag).sublist(0, 1 << tag);
}

List<int> _number(int n) => [5, ..._u64(n)];
List<int> _bytes(List<int> data) => [10, ..._length(data.length), ...data];
List<int> _object(_Fields fields) => [
      ..._length(fields.length),
      for (final entry in fields.entries) ...[
        entry.key.length,
        ...ascii.encode(entry.key),
        ...entry.value
      ]
    ];
List<int> _objects(List<_Fields> objects) => [
      0x80 | 12,
      ..._length(objects.length),
      for (final item in objects) ..._object(item)
    ];
Uint8List _binary(_Fields fields) => Uint8List.fromList([
      1,
      17,
      1,
      1,
      1,
      1,
      2,
      1,
      1,
      ..._object({'status': _bytes(ascii.encode('OK')), ...fields})
    ]);

Iterable<int> _numbers(Uint8List body, String name) sync* {
  final marker = String.fromCharCodes([name.length, ...ascii.encode(name), 5]);
  final bytes = ByteData.sublistView(body);
  for (final match in marker.allMatches(latin1.decode(body))) {
    yield bytes.getUint64(match.end, Endian.little);
  }
}

final class SyntheticNode {
  SyntheticNode._(this.blocks, this.start, this.fixture);
  final int start;
  final String fixture;
  static Future<SyntheticNode> load(String address) async {
    final fixture = Platform.environment['MULTISIG_TEST_CHAIN'];
    if (fixture == null)
      throw StateError(
          'Set MULTISIG_TEST_CHAIN to the synthetic_chain executable');
    final result = await Process.run(fixture, [address]);
    if (result.exitCode != 0) throw StateError('Test block generator failed');
    final blocks = const LineSplitter()
        .convert(result.stdout as String)
        .map(_Block.new)
        .toList();
    final start = blocks.indexWhere((block) => block.blob != '-');
    if (start < 1 || blocks.length != start + 61)
      throw StateError('Unexpected fixture');
    return SyntheticNode._(blocks, start, fixture);
  }

  final List<_Block> blocks;

  late final transport = WalletNode(network: Network.stagenet, request: call);

  /// Add a synthetic confirmation. The callback replaces it with an empty tip.
  Future<void Function()> include(SignedPayment payment) async {
    final process = await Process.start(fixture, ['--fork']);
    final lines = process.stdout
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .toList();
    final drained = stderr.addStream(process.stderr);
    process.stdin.add(_hex(blocks.last.hash));
    process.stdin.add(payment.transaction);
    await process.stdin.close();
    await drained;
    if (await process.exitCode != 0)
      throw StateError('Test fork generation failed');
    final rows = await lines;
    final included = _Block(rows[0]), replacement = _Block(rows[1]);
    final tx = rows[2].split(' ');
    if (base64.encode(_hex(tx[1])) != base64.encode(payment.hash)) {
      throw StateError('Signed transaction hash mismatch');
    }
    included.outputs = int.parse(tx[0]);
    included.transaction = {
      'prunable_hash': _bytes(_hex(tx[2])),
      'blob': _bytes(_hex(tx[3]))
    };
    blocks.add(included);
    return () {
      if (!identical(blocks.last, included)) throw StateError('Tip changed');
      blocks.last = replacement;
    };
  }

  Object _rpc(dynamic call) {
    if (call is List) return call.map(_rpc).toList();
    final params = call['params'];
    final result = switch (call['method']) {
      'on_get_block_hash' => blocks[params[0] as int].hash,
      'get_block' => {
          'blob': blocks[params['height'] as int].blob,
          'status': 'OK'
        },
      'get_fee_estimate' => {
          'fee': 20,
          'fees': [20, 40, 80, 100],
          'quantization_mask': 1,
          'status': 'OK'
        },
      _ => throw StateError('Unexpected test RPC'),
    };
    return {'jsonrpc': '2.0', 'id': call['id'], 'result': result};
  }

  Uint8List _reply(NodeRequest request) {
    final body = request.body;
    int field(String name) => _numbers(body, name).single;
    switch (request.route) {
      case 'get_height':
        return utf8
            .encode(jsonEncode({'height': blocks.length, 'status': 'OK'}));
      case 'json_rpc':
        return utf8.encode(jsonEncode(_rpc(jsonDecode(utf8.decode(body)))));
      case 'get_blocks.bin':
        final start = field('start_height');
        final heights =
            List.generate(field('max_block_count'), (i) => start + i);
        return _binary({
          'blocks': _objects([for (final i in heights) blocks[i].entry()]),
          'output_indices':
              _objects([for (final i in heights) blocks[i].indices(i)])
        });
      case 'get_output_distribution.bin':
        final start = field('from_height'), end = field('to_height');
        return _binary({
          'distributions': _objects([
            {
              'start_height': _number(start),
              'distribution':
                  _bytes([for (var i = start; i <= end; i++) ..._u64(i + 1)])
            }
          ])
        });
      case 'get_outs.bin':
        return _binary({
          'outs': _objects([
            for (final i in _numbers(body, 'index'))
              {
                'height': _number(i),
                'key': _bytes(blocks[i].key),
                'mask': _bytes(blocks[i].mask),
                'txid': _bytes(blocks[i].txid),
                'unlocked': [11, i + 60 < blocks.length ? 1 : 0]
              }
          ])
        });
      default:
        throw StateError('Unexpected node route');
    }
  }

  Future<NodeResponse> call(NodeRequest request) async {
    try {
      return NodeResponse(status: 200, body: _reply(request));
    } catch (error) {
      stderr.writeln(
          'Fixture failure on ${request.route} (${error.runtimeType})');
      rethrow;
    }
  }
}
