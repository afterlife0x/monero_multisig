import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

/// An ordered, reliable, authenticated pipe to one other device that carries
/// small JSON maps: in the app, a `cake_nearby` verified channel.
///
/// The group protocol does not trust the link for confidentiality or
/// integrity of envelopes (they are end-to-end), but relies on it for the
/// setup messages exchanged with the coordinator.
abstract interface class GroupLink {
  Future<void> send(Map<String, Object?> message);

  /// The next message. Throws when the link failed or closed.
  Future<Map<String, Object?>> receive();
}

/// Why a group protocol stopped.
class GroupProtocolException implements Exception {
  const GroupProtocolException(this.reason);

  final String reason;

  @override
  String toString() => 'GroupProtocolException: $reason';
}

/// Envelopes split into parts small enough for the link. `cake_nearby`
/// carries at most 6,144 bytes per frame after JSON, AES-GCM and two base64
/// encodings, so 3,000 raw bytes per part leaves a wide margin.
const partSize = 3000;

/// The largest envelope accepted: the core's payload limit (256 KiB) plus
/// envelope overhead, rounded up.
const maxEnvelope = 262144 + 2048;

/// Sends [envelope] as one or more `part` messages.
Future<void> sendEnvelope(GroupLink link, Uint8List envelope) async {
  final parts = (envelope.length + partSize - 1) ~/ partSize;
  for (var i = 0; i < parts; i++) {
    final end = (i + 1) * partSize < envelope.length
        ? (i + 1) * partSize
        : envelope.length;
    await link.send({
      't': 'part',
      'i': i,
      'n': parts,
      'd': base64.encode(Uint8List.sublistView(envelope, i * partSize, end)),
    });
  }
}

/// Reassembles envelopes from consecutive `part` messages of one link.
class EnvelopeAssembler {
  final _builder = BytesBuilder(copy: false);
  int _expected = 0, _next = 0;

  /// Adds a `part` message; returns the envelope when it is complete.
  Uint8List? add(Map<String, Object?> message) {
    final i = message['i'], n = message['n'], d = message['d'];
    if (i is! int ||
        n is! int ||
        d is! String ||
        n < 1 ||
        n > maxEnvelope ~/ partSize + 1) {
      throw const GroupProtocolException('malformed part');
    }
    if (i == 0) {
      if (_next != 0)
        throw const GroupProtocolException('interleaved envelope');
      _expected = n;
    } else if (i != _next || n != _expected) {
      throw const GroupProtocolException('parts out of order');
    }
    final bytes = base64.decode(d);
    if (bytes.length > partSize || (i < n - 1 && bytes.length != partSize)) {
      throw const GroupProtocolException('malformed part');
    }
    _builder.add(bytes);
    _next = i + 1;
    if (_next < _expected) return null;
    _next = 0;
    _expected = 0;
    return _builder.takeBytes();
  }
}

/// Reads a base64 field of at most [max] bytes (exactly [length] if given).
Uint8List bytesField(Map<String, Object?> message, String key,
    {int? length, int max = 4096}) {
  final value = message[key];
  if (value is! String) throw GroupProtocolException('missing $key');
  // Base64 of max bytes is at most this long; refuse longer text before
  // decoding it.
  if (value.length > (max + 2) ~/ 3 * 4) {
    throw GroupProtocolException('malformed $key');
  }
  final Uint8List bytes;
  try {
    bytes = base64.decode(value);
  } on FormatException {
    throw GroupProtocolException('malformed $key');
  }
  if (bytes.length > max || (length != null && bytes.length != length)) {
    throw GroupProtocolException('malformed $key');
  }
  return bytes;
}

/// The longest group name sent or kept, in characters.
const groupNameMaxLength = 40;

/// A group name fit to show: control characters and repeated spaces removed,
/// at most [groupNameMaxLength] characters. Null when nothing is left.
String? cleanGroupName(Object? value) {
  if (value is! String) return null;
  final runes = value.runes
      .map((r) => r < 0x20 ||
              (r >= 0x7f && r < 0xa0) ||
              (r >= 0x2028 && r <= 0x202e) ||
              (r >= 0x2066 && r <= 0x2069)
          ? 0x20
          : r)
      .toList();
  final text =
      String.fromCharCodes(runes).replaceAll(RegExp(r'\s+'), ' ').trim();
  if (text.isEmpty) return null;
  final kept = text.runes.take(groupNameMaxLength).toList();
  return String.fromCharCodes(kept).trim();
}

/// Reads an integer field within [min]..[max].
int intField(Map<String, Object?> message, String key, int min, int max) {
  final value = message[key];
  if (value is! int || value < min || value > max)
    throw GroupProtocolException('malformed $key');
  return value;
}
