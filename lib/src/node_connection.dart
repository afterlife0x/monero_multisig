import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'rust/api/node.dart';

/// Carries the Rust core's node requests over a Dart [HttpClient].
///
/// Pass the app's client factory so requests follow its network settings:
/// in Cake Wallet, `ProxyWrapper().getHttpClient` routes through Tor when Tor
/// is enabled. TLS certificates are checked as the client does by default;
/// nothing here disables that.
///
/// [call] never throws: every failure is returned in [NodeResponse.error],
/// because an exception thrown into Rust through the bridge would abort the
/// Rust side.
class NodeConnection {
  NodeConnection(
    this.base, {
    HttpClient Function()? httpClient,
    this.beforeRequest,
    this.timeout = const Duration(seconds: 20),
    this.requestTimeout = const Duration(minutes: 3),
  }) : _newClient = httpClient ?? HttpClient.new {
    if (!base.hasScheme || !base.hasAuthority) {
      throw ArgumentError.value(base, 'base', 'must be an absolute URL');
    }
  }

  /// The node, for example `http://127.0.0.1:18081/`.
  final Uri base;

  /// For each step of a request: connecting, and every chunk of the answer.
  final Duration timeout;

  /// For a whole request: a node that trickles bytes cannot hold a request
  /// (and the wallet's sync) open indefinitely.
  final Duration requestTimeout;

  /// Checked before every request; if it throws, the request is not sent
  /// (for example after the user turned on Tor in the middle of a sync).
  final Future<void> Function()? beforeRequest;

  final HttpClient Function() _newClient;
  HttpClient? _client;
  int _generation = 0;

  Future<NodeResponse> call(NodeRequest request) async {
    // The deadline is enforced inside the request, so a request that runs
    // out of time is cancelled (its connection closed), not abandoned.
    final watch = Stopwatch()..start();
    final generation = _generation;
    Duration step() {
      final left = requestTimeout - watch.elapsed;
      if (left <= Duration.zero) {
        throw TimeoutException('the node took too long', requestTimeout);
      }
      return left < timeout ? left : timeout;
    }

    HttpClientRequest? http;
    HttpClient? owner;
    try {
      final policy = beforeRequest;
      if (policy != null) await policy().timeout(step());
      if (generation != _generation) throw StateError('Connection closed');
      final client =
          owner = _client ??= (_newClient()..connectionTimeout = timeout);
      final path = base.path.endsWith('/') ? base.path : '${base.path}/';
      final uri = base.replace(path: '$path${request.route}');
      final remaining = step();
      final pending = client.postUrl(uri);
      final opened = http = await pending.timeout(remaining, onTimeout: () {
        // A late connection must never transmit a request after its deadline.
        pending.then<void>((lateRequest) => lateRequest.abort()).ignore();
        throw TimeoutException('Connection timed out', remaining);
      });
      if (generation != _generation) throw StateError('Connection closed');
      // A node answers where it was asked; it does not get to send the
      // wallet's requests (and login) elsewhere.
      opened.followRedirects = false;
      opened.headers.contentType = request.route.endsWith('.bin')
          ? ContentType.binary
          : ContentType.json;
      final authorization = request.authorization;
      if (authorization != null) {
        opened.headers.set(HttpHeaders.authorizationHeader, authorization);
      }
      opened.contentLength = request.body.length;
      opened.add(request.body);
      final response = await opened.close().timeout(step());
      final limit = request.maxResponseBytes;
      final body = BytesBuilder(copy: false);
      await for (final chunk in response.timeout(step())) {
        step();
        body.add(chunk);
        if (limit != null && BigInt.from(body.length) > limit) {
          throw const HttpException('response too large');
        }
      }
      return NodeResponse(
        status: response.statusCode,
        // monerod may send several challenges; use the first, as
        // monero-oxide's own client does.
        wwwAuthenticate: response.headers['www-authenticate']?.first,
        body: body.takeBytes(),
      );
    } catch (error) {
      // Cancel this request for real: a node stalling before its headers
      // must not keep the connection open.
      http?.abort(error);
      // A failed connection may be in any state: later requests use a fresh
      // client. The old one closes once its other requests finish, so a
      // failure here does not abort requests still in flight.
      if (owner != null && identical(_client, owner)) {
        _client = null;
        owner.close();
      }
      return NodeResponse(
          status: 0, body: Uint8List(0), error: error.toString());
    }
  }

  /// Closes the connections.
  void close() {
    _generation++;
    _client?.close(force: true);
    _client = null;
  }
}
