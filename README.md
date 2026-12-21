# EACD

Exponential Adaptive Cryptographic Defense is a modular Flutter application
security SDK. It provides an adaptive risk engine, AES-256-GCM support,
platform-backed secure storage, HTTPS-only Dio and HTTP integrations, and
optional native certificate pinning.

## Quick start

```dart
await EACD.initialize(config: const EACDConfig.production());

final dio = EACD.secureDio(baseUrl: 'https://api.example.com');
final client = EACD.secureHttpClient();

await EACD.secureStorage.write(key: 'access_token', value: token);
```

The package does not claim to make applications impossible to tamper with.
Client-side signals are bypassable and must be combined with server-side
authorization and validation.

## Platform support

- Android/iOS/macOS/Desktop: HTTPS-only and native certificate pinning on
  platforms where Dart `dart:io` is available.
- Web: HTTPS-only protection; native certificate pinning is unavailable.
- Secure storage uses `flutter_secure_storage` and falls back to no custom
  in-memory implementation only when explicitly injected for tests.

## Security limitations

Certificate pinning requires SHA-256 DER pins in Base64 or colon-separated hex.
Never disable certificate validation. Request signing and replay prevention
require corresponding server-side verification and are not client-only
security controls.

## Security policies

Use `SecurityPolicyConfiguration.profile(...)` for development, testing,
production, or custom profiles, then `SecurityPolicyEngine` to evaluate or
change classified policies:

```dart
final policies = SecurityPolicyEngine(
  SecurityPolicyConfiguration.profile(SecurityProfile.production),
);

final report = policies.evaluate(DataClassification.critical);
final coverage = policies.coverageReport();
```

Critical data policy is guarded: authenticated encryption, integrity
verification, and plaintext prohibition cannot be disabled. Policy changes
are audited; downgrades require explicit authorization and cannot silently
weaken production policy.
# eacd

# eacd
# eacd
