import 'package:eacd/src/adaptive/adaptive_engine.dart';
import 'package:eacd/src/adaptive/threat_signal.dart';
import 'package:eacd/src/crypto/crypto_engine.dart';
import 'package:eacd/src/policies/security_policy.dart';
import 'package:eacd/src/policies/security_policy_guard.dart';
import 'package:test/test.dart';

void main() {
  test('adaptive engine escalates for reliable threats', () {
    final engine = AdaptiveDefenseEngine();
    engine.report(ThreatSignal(
      id: 'debugger',
      severity: 40,
      confidence: 0.9,
    ));
    expect(engine.riskScore, greaterThan(0));
  });

  test('weak threat signals do not escalate', () {
    final engine = AdaptiveDefenseEngine();
    engine.report(ThreatSignal(
      id: 'weak',
      severity: 100,
      confidence: 0.2,
    ));
    expect(engine.riskScore, 0);
  });

  test('AES-GCM round trip', () async {
    final crypto = CryptoEngine();
    final key = await crypto.createKey();
    final ciphertext =
        await crypto.encryptString(plaintext: 'secret', key: key);
    final clear =
        await crypto.decryptString(ciphertext: ciphertext, key: key);
    expect(clear, 'secret');
  });

  test('AES-GCM rejects invalid authentication tag', () async {
    final crypto = CryptoEngine();
    final key = await crypto.createKey();
    final ciphertext =
        await crypto.encryptString(plaintext: 'secret', key: key);
    final tampered = '${ciphertext.substring(0, ciphertext.length - 1)}A';
    await expectLater(
      crypto.decryptString(ciphertext: tampered, key: key),
      throwsA(anything),
    );
  });

  test('critical policy cannot be weakened to plaintext', () {
    final engine = SecurityPolicyEngine(
      SecurityPolicyConfiguration.profile(SecurityProfile.custom),
    );
    expect(
      () => engine.changePolicy(
        classification: DataClassification.critical,
        policy: const ClassifiedSecurityPolicy(
          encryptionRequired: true,
          plaintextAllowed: true,
          integrityRequired: true,
        ),
        explicitDowngrade: true,
        actor: 'security-admin',
      ),
      throwsA(isA<PolicyGuardException>()),
    );
  });

  test('policy engine reports effective coverage', () {
    final engine = SecurityPolicyEngine(
      SecurityPolicyConfiguration.profile(SecurityProfile.production),
    );
    final critical = engine.evaluate(DataClassification.critical);
    final publicData = engine.evaluate(DataClassification.public);
    expect(critical.encryptionApplied, isTrue);
    expect(publicData.encryptionApplied, isFalse);
  });

  test('explicit downgrade is audited', () {
    final engine = SecurityPolicyEngine(
      SecurityPolicyConfiguration.profile(SecurityProfile.custom),
    );
    engine.changePolicy(
      classification: DataClassification.sensitive,
      policy: const ClassifiedSecurityPolicy(
        encryptionRequired: true,
        plaintextAllowed: false,
        integrityRequired: false,
      ),
      explicitDowngrade: true,
      actor: 'security-admin',
    );
    expect(engine.auditLog, hasLength(1));
    expect(engine.auditLog.single.downgrade, isTrue);
  });
}
