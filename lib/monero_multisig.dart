/// Native Monero group creation and encrypted member storage.
library;

import 'dart:async';
import 'dart:typed_data';

import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart'
    show ExternalLibrary;

import 'advanced.dart';
import 'src/rust/frb_generated.dart';

export 'advanced.dart'
    show
        GroupLink,
        GroupProtocolException,
        spendsPurpose,
        maxSpendsPerExchange,
        Network,
        ErrorKind,
        MultisigError,
        Priority,
        NodeRequest,
        NodeResponse,
        NodeLogin,
        NodeConnection;

part 'src/payment_wallet.dart';
part 'src/vault.dart';

/// The native runtime is shared within an isolate.
abstract final class MoneroMultisig {
  static Future<void>? _ready;
  static String? _path;
  static bool _stopped = false;
  static int _vaults = 0;

  static void _checkRunning() {
    if (_stopped) throw StateError('Multisig runtime has shut down');
  }

  /// Final teardown for a CLI or a retiring isolate. Await all advanced API
  /// work first. Disposing the callback port is terminal for this isolate.
  /// Mobile hosts normally leave it open for the lifetime of the app.
  static Future<void> shutdown() async {
    final ready = _ready;
    if (ready == null || _stopped) return;
    await ready;
    if (_stopped) return;
    if (_vaults != 0) throw StateError('Close all vaults before shutdown');
    _stopped = true;
    MoneroMultisigLib.dispose();
  }

  /// Use an absolute library path on desktop or the plugin loader on mobile.
  static Future<void> initialize({String? libraryPath}) {
    if (_stopped)
      return Future.error(StateError('Multisig runtime has shut down'));
    final current = _ready;
    if (current != null) {
      if (libraryPath != null && libraryPath != _path) {
        return Future.error(
            StateError('A different library is already selected'));
      }
      return current;
    }
    _path = libraryPath;
    return _ready = Future.sync(() => MoneroMultisigLib.init(
          externalLibrary:
              libraryPath == null ? null : ExternalLibrary.open(libraryPath),
        )).catchError((Object error, StackTrace trace) {
      _ready = null;
      _path = null;
      Error.throwWithStackTrace(error, trace);
    });
  }
}
