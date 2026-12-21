enum SecurityEventType {
  initialized,
  scanCompleted,
  threatDetected,
  levelChanged,
  storageFailure,
  networkFailure,
}

class SecurityEvent {
  final SecurityEventType type;
  final String message;
  final DateTime timestamp;

  SecurityEvent({
    required this.type,
    required this.message,
    DateTime? timestamp,
  }) : timestamp = timestamp ?? DateTime.now();
}
