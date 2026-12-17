import 'dart:convert';
import 'dart:typed_data';

final _hexRe = RegExp(r'^[0-9a-fA-F]*$');
final _b64urlRe = RegExp(r'^[A-Za-z0-9_-]*$');

/// UTF-8 bytes of [text]. Unpaired surrogates become U+FFFD, as in JavaScript.
Uint8List utf8Bytes(String text) => Uint8List.fromList(utf8.encode(text));

/// Decode hex. Throws [ArgumentError] on bad input or the wrong [length] (in bytes).
Uint8List hexToBytes(String hex, {int? length, String name = 'value'}) {
  if (hex.length.isOdd ||
      !_hexRe.hasMatch(hex) ||
      (length != null && hex.length != length * 2)) {
    throw ArgumentError(length != null
        ? '$name must be $length bytes of hex'
        : '$name must be hex');
  }
  final out = Uint8List(hex.length ~/ 2);
  for (var i = 0; i < out.length; i++) {
    out[i] = int.parse(hex.substring(i * 2, i * 2 + 2), radix: 16);
  }
  return out;
}

/// Lower-case hex.
String bytesToHex(List<int> bytes) {
  final sb = StringBuffer();
  for (final b in bytes) {
    sb.write(b.toRadixString(16).padLeft(2, '0'));
  }
  return sb.toString();
}

/// Base64url without padding.
String bytesToBase64url(List<int> bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');

/// Strict base64url decode. Returns null on invalid input. Up to two trailing "=" are tolerated.
Uint8List? base64urlToBytes(String text) {
  var s = text;
  if (s.endsWith('==')) {
    s = s.substring(0, s.length - 2);
  } else if (s.endsWith('=')) {
    s = s.substring(0, s.length - 1);
  }
  if (!_b64urlRe.hasMatch(s) || s.length % 4 == 1) return null;
  try {
    return base64Url.decode(s + '=' * ((4 - s.length % 4) % 4));
  } on FormatException {
    return null;
  }
}

Uint8List concatBytes(List<List<int>> parts) {
  final out = Uint8List(parts.fold<int>(0, (n, p) => n + p.length));
  var o = 0;
  for (final p in parts) {
    out.setRange(o, o + p.length, p);
    o += p.length;
  }
  return out;
}

String bytesToBits(List<int> bytes) =>
    bytes.map((b) => b.toRadixString(2).padLeft(8, '0')).join();

/// JSON string literal exactly as ECMAScript `JSON.stringify` writes it:
/// escapes `"` `\` and control characters (short forms where they exist,
/// otherwise lower-case `\u00xx`), escapes unpaired surrogates as `\udxxx`,
/// and leaves everything else (including non-ASCII, `/`, U+2028) literal.
String jsonStringLiteral(String s) {
  final b = StringBuffer('"');
  for (var i = 0; i < s.length; i++) {
    final c = s.codeUnitAt(i);
    if (c == 0x22) {
      b.write(r'\"');
    } else if (c == 0x5c) {
      b.write(r'\\');
    } else if (c == 0x08) {
      b.write(r'\b');
    } else if (c == 0x0c) {
      b.write(r'\f');
    } else if (c == 0x0a) {
      b.write(r'\n');
    } else if (c == 0x0d) {
      b.write(r'\r');
    } else if (c == 0x09) {
      b.write(r'\t');
    } else if (c < 0x20) {
      b.write(r'\u');
      b.write(c.toRadixString(16).padLeft(4, '0'));
    } else if (c >= 0xd800 && c <= 0xdbff) {
      final next = i + 1 < s.length ? s.codeUnitAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        b.writeCharCode(c);
        b.writeCharCode(next);
        i++;
      } else {
        b.write(r'\u');
        b.write(c.toRadixString(16));
      }
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      b.write(r'\u');
      b.write(c.toRadixString(16));
    } else {
      b.writeCharCode(c);
    }
  }
  b.write('"');
  return b.toString();
}
