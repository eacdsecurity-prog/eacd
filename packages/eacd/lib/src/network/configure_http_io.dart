import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';

http.Client configureHttp(List<String> pinnedSha256Hashes) {
  if (pinnedSha256Hashes.isEmpty) return http.Client();
  final pins = pinnedSha256Hashes
      .map((pin) => pin.replaceAll(':', '').toLowerCase())
      .toSet();
  final native = HttpClient();
  native.badCertificateCallback = (certificate, host, port) {
    final hash = sha256.convert(certificate.der);
    final base64Pin = base64.encode(hash.bytes).replaceAll('=', '');
    final hexPin = hash.bytes
        .map((byte) => byte.toRadixString(16).padLeft(2, '0'))
        .join();
    return pins.contains(base64Pin) || pins.contains(hexPin);
  };
  return IOClient(native);
}
