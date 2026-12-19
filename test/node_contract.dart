import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:monero_multisig/advanced.dart';

final class _Headers implements HttpHeaders {
  @override
  ContentType? contentType;
  @override
  List<String>? operator [](String name) => null;
  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

final class _Response extends Stream<List<int>> implements HttpClientResponse {
  _Response(this.statusCode, this.bytes);
  final Stream<List<int>> bytes;
  @override
  final int statusCode;
  @override
  final HttpHeaders headers = _Headers();
  @override
  StreamSubscription<List<int>> listen(void Function(List<int>)? onData,
          {Function? onError, void Function()? onDone, bool? cancelOnError}) =>
      bytes.listen(onData,
          onError: onError, onDone: onDone, cancelOnError: cancelOnError);
  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

final class _Request implements HttpClientRequest {
  _Request(this.reply);
  final Future<HttpClientResponse> reply;
  bool aborted = false;
  @override
  bool followRedirects = true;
  @override
  int contentLength = 0;
  @override
  final HttpHeaders headers = _Headers();
  @override
  void add(List<int> data) {}
  @override
  Future<HttpClientResponse> close() => reply;
  @override
  void abort([Object? exception, StackTrace? stackTrace]) {
    aborted = true;
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

final class _Client implements HttpClient {
  _Client(this.nextRequest);
  final Future<HttpClientRequest> Function() nextRequest;
  int closes = 0;
  @override
  Duration? connectionTimeout;
  @override
  Future<HttpClientRequest> postUrl(Uri url) => nextRequest();
  @override
  void close({bool force = false}) {
    closes++;
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

Future<void> checkNodeContract() async {
  final uri = Uri.parse('https://node.invalid/');
  final request = NodeRequest(route: 'json_rpc', body: Uint8List(2));
  NodeConnection connection(_Client client) => NodeConnection(uri,
      httpClient: () => client,
      requestTimeout: const Duration(milliseconds: 80));
  final redirect = _Request(Future.value(_Response(307, const Stream.empty())));
  final redirectClient = connection(_Client(() async => redirect));
  final response = await redirectClient.call(request);
  if (response.status != 307 || redirect.followRedirects)
    throw StateError('Redirect policy failed');
  redirectClient.close();

  for (final stalled in [true, false]) {
    final stream = Stream<List<int>>.periodic(
        const Duration(milliseconds: 5), (_) => Uint8List(1));
    final write = _Request(stalled
        ? Completer<HttpClientResponse>().future
        : Future.value(_Response(200, stream)));
    final node = connection(_Client(() async => write));
    final result = await node.call(request).timeout(const Duration(seconds: 2));
    if (result.error == null || !write.aborted)
      throw StateError('Deadline failed');
    node.close();
  }

  final lateConnection = Completer<HttpClientRequest>();
  final node = connection(_Client(() => lateConnection.future));
  final lateReply = await node.call(request);
  final lateWrite = _Request(Completer<HttpClientResponse>().future);
  lateConnection.complete(lateWrite);
  await Future<void>.delayed(Duration.zero);
  if (lateReply.error == null || !lateWrite.aborted)
    throw StateError('Late request remained open');
  node.close();

  // Two requests fail on the original connection on opposite sides of a
  // reconnect. The second failure must leave the new client untouched.
  final outstanding = Completer<HttpClientRequest>();
  var calls = 0;
  final old = _Client(() =>
      calls++ == 0 ? outstanding.future : Future.error(StateError('offline')));
  final fresh = _Client(
      () async => _Request(Future.value(_Response(200, const Stream.empty()))));
  final shared =
      NodeConnection(uri, httpClient: () => calls == 0 ? old : fresh);
  final first = shared.call(request);
  await shared.call(request);
  final success = await shared.call(request);
  outstanding.completeError(StateError('closed'));
  await first;
  if (success.status != 200 || old.closes != 1 || fresh.closes != 0)
    throw StateError('Wrong client closed');
  shared.close();

  final policy = Completer<void>();
  var opened = false;
  final guarded = NodeConnection(uri,
      beforeRequest: () => policy.future,
      httpClient: () {
        opened = true;
        return fresh;
      });
  final waiting = guarded.call(request);
  guarded.close();
  policy.complete();
  if ((await waiting).error == null || opened)
    throw StateError('Reopened after close');
}
