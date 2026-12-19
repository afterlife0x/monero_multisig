import 'dart:convert';
import 'dart:typed_data';

import 'group/ceremony.dart';
import 'group/link.dart';
import 'rust/api/ceremony.dart';
import 'rust/api/signing.dart';

/// Host metadata inside an encrypted version-one member backup.
typedef BackupDetails = ({
  String name,
  Network network,
  int restoreHeight,
  bool verified,
  Map<int, Uint8List> commits,
});

Uint8List encodeBackupDetails(BackupDetails details, GroupKeysHandle keys) {
  if (details.restoreHeight < 0) throw ArgumentError('Invalid restore height');
  return utf8.encode(jsonEncode({
    'format': 1,
    'name': cleanGroupName(details.name) ?? 'Group',
    'network': details.network.name,
    'restoreHeight': details.restoreHeight,
    'complete': isGroupComplete(keys, details.commits),
    'verified': details.verified,
    'commits': {
      for (final e in details.commits.entries)
        '${e.key}': base64.encode(e.value)
    },
  }));
}

/// The legacy complete flag is advisory. Retain only verifiable peer commits.
BackupDetails decodeBackupDetails(Uint8List bytes, GroupKeysHandle keys) {
  const invalid = FormatException('The backup file has unreadable details.');
  final Object? data;
  try {
    data = jsonDecode(utf8.decode(bytes));
  } on FormatException {
    throw invalid;
  }
  if (data is! Map<String, Object?> ||
      data['format'] != 1 ||
      data['format'] is! int) throw invalid;
  final networkName = data['network'];
  final network =
      Network.values.where((n) => n.name == networkName).firstOrNull;
  final height = data['restoreHeight'];
  if (network == null || height is! int || height < 0) throw invalid;
  final info = keys.info();
  final commits = <int, Uint8List>{};
  final raw = data['commits'];
  if (raw is Map) {
    for (var i = 1; i <= info.participants; i++) {
      if (i == info.participant) continue;
      final value = raw['$i'];
      if (value is! String || value.length != 88) continue;
      try {
        final signature = base64.decode(value);
        if (signature.length == 64 &&
            keys.verifyCommit(index: i, signature: signature)) {
          commits[i] = signature;
        }
      } on FormatException {
        // An incomplete group can collect valid commits again.
      }
    }
  }
  return (
    name: cleanGroupName(data['name']) ?? 'Group',
    network: network,
    restoreHeight: height,
    verified: data['verified'] == true,
    commits: commits
  );
}
