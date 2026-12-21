import '../adaptive/adaptive_engine.dart';

class SecurityStatus {
  final SecurityLevel level;
  final int riskScore;
  final DateTime scannedAt;

  const SecurityStatus({
    required this.level,
    required this.riskScore,
    required this.scannedAt,
  });
}
