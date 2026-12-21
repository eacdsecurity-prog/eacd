import 'security_policy.dart';

class SecurityPolicyGuard {
  final SecurityPolicyConfiguration configuration;
  final Map<DataClassification, ClassifiedSecurityPolicy> policies;
  final List<PolicyAuditEntry> auditLog = [];

  SecurityPolicyGuard(this.configuration)
      : policies =
            Map<DataClassification, ClassifiedSecurityPolicy>.from(
          configuration.policies,
        );

  void validate() {
    for (final classification in DataClassification.values) {
      final policy = policies[classification];
      if (policy == null) {
        throw PolicyGuardException(
          'missing-classification',
          'No policy is configured for ${classification.name}.',
        );
      }
      if (classification == DataClassification.critical &&
          (!policy.authenticatedEncryptionRequired ||
              !policy.encryptionRequired ||
              policy.plaintextAllowed ||
              !policy.integrityRequired)) {
        throw PolicyGuardException(
          'critical-policy-weakening',
          'Critical data requires authenticated encryption, integrity '
          'verification, and no plaintext fallback.',
        );
      }
      if (policy.authenticatedEncryptionRequired && !policy.encryptionRequired) {
        throw PolicyGuardException(
          'invalid-authenticated-encryption',
          'Authenticated encryption implies encryption.',
        );
      }
      if (policy.retention != null &&
          policy.retention!.isNegative) {
        throw PolicyGuardException(
          'invalid-retention',
          'Retention cannot be negative.',
        );
      }
      if (policy.cacheExpiration != null &&
          policy.cacheExpiration!.isNegative) {
        throw PolicyGuardException(
          'invalid-cache-expiration',
          'Cache expiration cannot be negative.',
        );
      }
    }
  }

  bool isDowngrade(
    ClassifiedSecurityPolicy previous,
    ClassifiedSecurityPolicy next,
  ) =>
      (previous.authenticatedEncryptionRequired &&
          !next.authenticatedEncryptionRequired) ||
      (previous.encryptionRequired && !next.encryptionRequired) ||
      (previous.integrityRequired && !next.integrityRequired) ||
      (!previous.plaintextAllowed && next.plaintextAllowed) ||
      (previous.requestSigning && !next.requestSigning) ||
      (previous.certificatePinning && !next.certificatePinning) ||
      (previous.runtimeDetection && !next.runtimeDetection);

  void authorizeChange({
    required DataClassification classification,
    required ClassifiedSecurityPolicy previous,
    required ClassifiedSecurityPolicy next,
    required bool explicitDowngrade,
    required String actor,
  }) {
    final downgrade = isDowngrade(previous, next);
    if (downgrade &&
        (!explicitDowngrade ||
            actor.trim().isEmpty ||
            configuration.profile == SecurityProfile.production)) {
      throw PolicyGuardException(
        'downgrade-not-authorized',
        'Security downgrades require explicit authorization and a custom '
        'policy profile.',
      );
    }
  }

  void recordAudit({
    required DataClassification classification,
    required String actor,
    required bool downgrade,
  }) {
    auditLog.add(PolicyAuditEntry(
      classification: classification,
      actor: actor,
      downgrade: downgrade,
    ));
  }
}

class SecurityPolicyEngine {
  final Map<DataClassification, ClassifiedSecurityPolicy> _policies;
  final SecurityPolicyGuard guard;

  SecurityPolicyEngine(SecurityPolicyConfiguration configuration)
      : _policies =
            Map<DataClassification, ClassifiedSecurityPolicy>.from(
          configuration.policies,
        ),
        guard = SecurityPolicyGuard(configuration) {
    guard.validate();
  }

  ClassifiedSecurityPolicy policyFor(DataClassification classification) =>
      _policies[classification]!;

  EffectiveSecurityPolicy evaluate(DataClassification classification) {
    final policy = policyFor(classification);
    return EffectiveSecurityPolicy(
      classification: classification,
      policy: policy,
      encryptionApplied: policy.encryptionRequired ||
          policy.authenticatedEncryptionRequired,
      integrityApplied: policy.integrityRequired ||
          policy.authenticatedEncryptionRequired,
      runtimeDetectionApplied: policy.runtimeDetection,
    );
  }

  void changePolicy({
    required DataClassification classification,
    required ClassifiedSecurityPolicy policy,
    bool explicitDowngrade = false,
    String actor = '',
  }) {
    final previous = _policies[classification]!;
    guard.authorizeChange(
      classification: classification,
      previous: previous,
      next: policy,
      explicitDowngrade: explicitDowngrade,
      actor: actor,
    );
    _policies[classification] = policy;
    guard.policies[classification] = policy;
    try {
      guard.validate();
    } catch (_) {
      _policies[classification] = previous;
      guard.policies[classification] = previous;
      rethrow;
    }
    guard.recordAudit(
      classification: classification,
      actor: actor,
      downgrade: guard.isDowngrade(previous, policy),
    );
  }

  List<Map<String, Object?>> coverageReport() => DataClassification.values
      .map((classification) => evaluate(classification).toReport())
      .toList();

  List<PolicyAuditEntry> get auditLog => List.unmodifiable(guard.auditLog);
}
