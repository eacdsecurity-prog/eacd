enum DataClassification { critical, sensitive, standard, public }

enum SecurityProfile { development, testing, production, custom }

enum PolicyMigrationBehavior {
  preserve,
  rejectUnsafe,
  reencrypt,
}

class ClassifiedSecurityPolicy {
  final bool authenticatedEncryptionRequired;
  final bool encryptionRequired;
  final bool plaintextAllowed;
  final bool integrityRequired;
  final Duration? retention;
  final Duration? cacheExpiration;
  final bool requestSigning;
  final bool certificatePinning;
  final bool runtimeDetection;
  final bool eventCollection;

  const ClassifiedSecurityPolicy({
    this.authenticatedEncryptionRequired = false,
    this.encryptionRequired = false,
    this.plaintextAllowed = true,
    this.integrityRequired = false,
    this.retention,
    this.cacheExpiration,
    this.requestSigning = false,
    this.certificatePinning = false,
    this.runtimeDetection = false,
    this.eventCollection = true,
  });

  ClassifiedSecurityPolicy copyWith({
    bool? authenticatedEncryptionRequired,
    bool? encryptionRequired,
    bool? plaintextAllowed,
    bool? integrityRequired,
    Duration? retention,
    Duration? cacheExpiration,
    bool? requestSigning,
    bool? certificatePinning,
    bool? runtimeDetection,
    bool? eventCollection,
  }) =>
      ClassifiedSecurityPolicy(
        authenticatedEncryptionRequired:
            authenticatedEncryptionRequired ??
                this.authenticatedEncryptionRequired,
        encryptionRequired: encryptionRequired ?? this.encryptionRequired,
        plaintextAllowed: plaintextAllowed ?? this.plaintextAllowed,
        integrityRequired: integrityRequired ?? this.integrityRequired,
        retention: retention ?? this.retention,
        cacheExpiration: cacheExpiration ?? this.cacheExpiration,
        requestSigning: requestSigning ?? this.requestSigning,
        certificatePinning: certificatePinning ?? this.certificatePinning,
        runtimeDetection: runtimeDetection ?? this.runtimeDetection,
        eventCollection: eventCollection ?? this.eventCollection,
      );
}

class SecurityPolicyConfiguration {
  final SecurityProfile profile;
  final Map<DataClassification, ClassifiedSecurityPolicy> policies;
  final PolicyMigrationBehavior migrationBehavior;

  SecurityPolicyConfiguration({
    required this.profile,
    required Map<DataClassification, ClassifiedSecurityPolicy> policies,
    this.migrationBehavior = PolicyMigrationBehavior.rejectUnsafe,
  }) : policies = Map.unmodifiable(policies);

  factory SecurityPolicyConfiguration.profile(
    SecurityProfile profile,
  ) {
    final policies = _defaultPolicies();
    return SecurityPolicyConfiguration(
      profile: profile,
      policies: policies,
      migrationBehavior: profile == SecurityProfile.production
          ? PolicyMigrationBehavior.rejectUnsafe
          : PolicyMigrationBehavior.preserve,
    );
  }

  static Map<DataClassification, ClassifiedSecurityPolicy> _defaultPolicies() =>
      const {
        DataClassification.critical: ClassifiedSecurityPolicy(
          authenticatedEncryptionRequired: true,
          encryptionRequired: true,
          plaintextAllowed: false,
          integrityRequired: true,
          requestSigning: true,
          certificatePinning: true,
          runtimeDetection: true,
          eventCollection: true,
        ),
        DataClassification.sensitive: ClassifiedSecurityPolicy(
          encryptionRequired: true,
          plaintextAllowed: false,
          integrityRequired: true,
          requestSigning: true,
          certificatePinning: true,
          runtimeDetection: true,
        ),
        DataClassification.standard: ClassifiedSecurityPolicy(),
        DataClassification.public: ClassifiedSecurityPolicy(
          plaintextAllowed: true,
          eventCollection: false,
        ),
      };
}

class EffectiveSecurityPolicy {
  final DataClassification classification;
  final ClassifiedSecurityPolicy policy;
  final bool encryptionApplied;
  final bool integrityApplied;
  final bool runtimeDetectionApplied;

  const EffectiveSecurityPolicy({
    required this.classification,
    required this.policy,
    required this.encryptionApplied,
    required this.integrityApplied,
    required this.runtimeDetectionApplied,
  });

  Map<String, Object?> toReport() => {
        'classification': classification.name,
        'encryptionApplied': encryptionApplied,
        'integrityApplied': integrityApplied,
        'runtimeDetectionApplied': runtimeDetectionApplied,
        'authenticatedEncryptionRequired':
            policy.authenticatedEncryptionRequired,
        'requestSigning': policy.requestSigning,
        'certificatePinning': policy.certificatePinning,
      };
}

class PolicyAuditEntry {
  final DataClassification classification;
  final DateTime timestamp;
  final String actor;
  final bool downgrade;

  PolicyAuditEntry({
    required this.classification,
    required this.actor,
    required this.downgrade,
  }) : timestamp = DateTime.now();
}

class PolicyGuardException implements Exception {
  final String code;
  final String message;

  const PolicyGuardException(this.code, this.message);

  @override
  String toString() => 'PolicyGuardException($code): $message';
}
