import 'threat_signal.dart';

enum SecurityLevel { normal, elevated, high, critical }

class AdaptiveDefenseEngine {
  int riskScore = 0;
  SecurityLevel level = SecurityLevel.normal;
  final List<ThreatSignal> history = [];

  final int elevatedThreshold;
  final int highThreshold;
  final int criticalThreshold;

  AdaptiveDefenseEngine({
    this.elevatedThreshold = 25,
    this.highThreshold = 50,
    this.criticalThreshold = 75,
  });

  int report(ThreatSignal signal) {
    if (signal.confidence < 0.5) return riskScore;
    history.add(signal);
    final weighted = (signal.severity * signal.confidence).round();
    riskScore = (riskScore * 0.85 + weighted).clamp(0, 100).round();
    level = _levelForScore(riskScore);
    return riskScore;
  }

  SecurityLevel _levelForScore(int score) {
    if (score >= criticalThreshold) return SecurityLevel.critical;
    if (score >= highThreshold) return SecurityLevel.high;
    if (score >= elevatedThreshold) return SecurityLevel.elevated;
    return SecurityLevel.normal;
  }

  void recover() {
    riskScore = (riskScore * 0.5).round();
    level = _levelForScore(riskScore);
  }

  void reset() {
    riskScore = 0;
    level = SecurityLevel.normal;
  }
}
