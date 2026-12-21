import '../policies/security_policy.dart';

class EACDConfig {
  final bool adaptiveDefense;
  final bool networkProtection;
  final bool storageProtection;
  final bool runtimeProtection;
  final bool allowInsecureCertificates;
  final SecurityPolicyConfiguration? policyConfiguration;

  const EACDConfig({
    this.adaptiveDefense = true,
    this.networkProtection = true,
    this.storageProtection = true,
    this.runtimeProtection = true,
    this.allowInsecureCertificates = false,
    this.policyConfiguration,
  });

  const EACDConfig.production({
    this.adaptiveDefense = true,
    this.networkProtection = true,
    this.storageProtection = true,
    this.runtimeProtection = true,
    this.policyConfiguration,
  }) : allowInsecureCertificates = false;
}
