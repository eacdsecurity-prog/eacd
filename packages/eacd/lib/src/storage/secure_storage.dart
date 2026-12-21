import 'package:flutter_secure_storage/flutter_secure_storage.dart';

abstract class SecureKeyValueStore {
  Future<void> write({required String key, required String value});
  Future<String?> read({required String key});
  Future<void> delete({required String key});
}

class PlatformSecureStorage implements SecureKeyValueStore {
  final FlutterSecureStorage _storage;

  PlatformSecureStorage({FlutterSecureStorage? storage})
      : _storage = storage ?? const FlutterSecureStorage();

  @override
  Future<void> write({required String key, required String value}) =>
      _storage.write(key: key, value: value);

  @override
  Future<String?> read({required String key}) => _storage.read(key: key);

  @override
  Future<void> delete({required String key}) => _storage.delete(key: key);
}

class InMemorySecureStorage implements SecureKeyValueStore {
  final Map<String, String> _values = {};

  @override
  Future<void> write({required String key, required String value}) async {
    _values[key] = value;
  }

  @override
  Future<String?> read({required String key}) async => _values[key];

  @override
  Future<void> delete({required String key}) async {
    _values.remove(key);
  }
}

class EACDSecureStorage {
  SecureKeyValueStore store;

  EACDSecureStorage({SecureKeyValueStore? store})
      : store = store ?? PlatformSecureStorage();

  Future<void> write({required String key, required String value}) =>
      store.write(key: key, value: value);

  Future<String?> read({required String key}) => store.read(key: key);

  Future<void> delete({required String key}) => store.delete(key: key);
}
