import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';

class CryptoEngine {
  static final AesGcm _aes = AesGcm.with256bits();
  static final Random _random = Random.secure();

  Future<SecretKey> createKey() => _aes.newSecretKey();

  Future<List<int>> randomBytes(int length) async =>
      List<int>.generate(length, (_) => _random.nextInt(256));

  Future<String> encryptString({
    required String plaintext,
    required SecretKey key,
  }) async {
    final nonce = await randomBytes(12);
    final box = await _aes.encrypt(
      utf8.encode(plaintext),
      secretKey: key,
      nonce: nonce,
    );
    final payload = <int>[...nonce, ...box.cipherText, ...box.mac.bytes];
    return base64UrlEncode(payload);
  }

  Future<String> decryptString({
    required String ciphertext,
    required SecretKey key,
  }) async {
    final payload = base64Url.decode(ciphertext);
    if (payload.length < 28) throw const FormatException('Invalid ciphertext');
    final nonce = payload.sublist(0, 12);
    final macBytes = payload.sublist(payload.length - 16);
    final cipherText = payload.sublist(12, payload.length - 16);
    final box = SecretBox(cipherText, nonce: nonce, mac: Mac(macBytes));
    final clear = await _aes.decrypt(box, secretKey: key);
    return utf8.decode(clear);
  }

  Future<List<int>> encryptBytes({
    required List<int> plaintext,
    required SecretKey key,
  }) async {
    final nonce = await randomBytes(12);
    final box = await _aes.encrypt(
      plaintext,
      secretKey: key,
      nonce: nonce,
    );
    return Uint8List.fromList([...nonce, ...box.cipherText, ...box.mac.bytes]);
  }

  Future<List<int>> decryptBytes({
    required List<int> ciphertext,
    required SecretKey key,
  }) async {
    if (ciphertext.length < 28) throw const FormatException('Invalid ciphertext');
    final nonce = ciphertext.sublist(0, 12);
    final macBytes = ciphertext.sublist(ciphertext.length - 16);
    final cipherText = ciphertext.sublist(12, ciphertext.length - 16);
    final box = SecretBox(cipherText, nonce: nonce, mac: Mac(macBytes));
    return _aes.decrypt(box, secretKey: key);
  }
}
