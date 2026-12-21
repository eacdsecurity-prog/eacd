import 'dart:async';

import 'package:flutter/widgets.dart';
import 'package:dio/dio.dart';
import 'package:http/http.dart' as http;

import '../adaptive/adaptive_engine.dart';
import '../adaptive/threat_signal.dart';
import '../crypto/crypto_engine.dart';
import '../network/dio_secure.dart';
import '../network/http_secure.dart';
import '../storage/secure_storage.dart';
import '../policies/security_policy.dart';
import '../policies/security_policy_guard.dart';
import 'config.dart';
import 'events.dart';
import 'status.dart';

class EACD {
  EACD._();

  static EACDConfig _config = const EACDConfig();
  static final AdaptiveDefenseEngine _adaptive = AdaptiveDefenseEngine();
  static final StreamController<SecurityEvent> _events =
      StreamController<SecurityEvent>.broadcast();
  static final CryptoEngine crypto = CryptoEngine();
  static EACDSecureStorage secureStorage = EACDSecureStorage();
  static late SecurityPolicyEngine policyEngine;
  static bool _initialized = false;

  static Stream<SecurityEvent> get onSecurityEvent => _events.stream;

  static Future<void> initialize({EACDConfig? config}) async {
    _config = config ?? const EACDConfig.production();
    policyEngine = SecurityPolicyEngine(
      _config.policyConfiguration ??
          SecurityPolicyConfiguration.profile(SecurityProfile.production),
    );
    _initialized = true;
    _events.add(SecurityEvent(
      type: SecurityEventType.initialized,
      message: 'EACD initialized',
    ));
  }

  static Future<SecurityStatus> securityScan() async {
    _ensureInitialized();
    final status = SecurityStatus(
      level: _adaptive.level,
      riskScore: _adaptive.riskScore,
      scannedAt: DateTime.now(),
    );
    _events.add(SecurityEvent(
      type: SecurityEventType.scanCompleted,
      message: 'Security scan completed',
    ));
    return status;
  }

  static Future<SecurityStatus> scan() => securityScan();

  static int reportThreat(ThreatSignal signal) {
    _ensureInitialized();
    final oldLevel = _adaptive.level;
    final score = _adaptive.report(signal);
    _events.add(SecurityEvent(
      type: SecurityEventType.threatDetected,
      message: 'Threat ${signal.id} detected',
    ));
    if (oldLevel != _adaptive.level) {
      _events.add(SecurityEvent(
        type: SecurityEventType.levelChanged,
        message: 'Adaptive security level changed',
      ));
    }
    return score;
  }

  static void recover() => _adaptive.recover();

  static Dio secureDio({
    String? baseUrl,
    List<String> pinnedSha256Hashes = const [],
  }) {
    _ensureInitialized();
    return createSecureDio(
      baseUrl: baseUrl,
      pinnedSha256Hashes: pinnedSha256Hashes,
      httpsOnly: _config.networkProtection,
    );
  }

  static http.Client secureHttpClient({
    List<String> pinnedSha256Hashes = const [],
  }) {
    _ensureInitialized();
    return createSecureHttpClient(
      pinnedSha256Hashes: pinnedSha256Hashes,
      httpsOnly: _config.networkProtection,
    );
  }

  static Widget protect({required Widget child}) =>
      EACDProtected(child: child);

  static void _ensureInitialized() {
    if (!_initialized) {
      throw StateError('EACD.initialize() must be called before use');
    }
  }
}

class EACDProtected extends StatelessWidget {
  final Widget child;

  const EACDProtected({super.key, required this.child});

  @override
  Widget build(BuildContext context) => child;
}
