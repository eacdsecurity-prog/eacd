import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:dio/dio.dart';
import 'package:dio/io.dart';

void configureDio(Dio dio, List<String> pinnedSha256Hashes) {
  if (pinnedSha256Hashes.isEmpty) return;
  final pins = pinnedSha256Hashes
      .map((pin) => pin.replaceAll(':', '').toLowerCase())
      .toSet();
  dio.httpClientAdapter = IOHttpClientAdapter(
    createHttpClient: () {
      final client = HttpClient();
      client.badCertificateCallback = (certificate, host, port) {
        final hash = sha256.convert(certificate.der);
        final digest = base64.encode(hash.bytes).replaceAll('=', '');
        final hex = hash.bytes
            .map((byte) => byte.toRadixString(16).padLeft(2, '0'))
            .join();
        return pins.contains(digest) || pins.contains(digest.toLowerCase()) ||
            pins.contains(hex);
      };
      return client;
    },
  );
}
