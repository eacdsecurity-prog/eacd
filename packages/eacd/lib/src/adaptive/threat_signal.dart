class ThreatSignal {
  final String id;
  final int severity;
  final double confidence;
  final DateTime timestamp;

  ThreatSignal({
    required this.id,
    required this.severity,
    required this.confidence,
    DateTime? timestamp,
  }) : timestamp = timestamp ?? DateTime.now();
}
