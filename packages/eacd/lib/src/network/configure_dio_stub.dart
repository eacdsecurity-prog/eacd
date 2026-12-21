import 'package:dio/dio.dart';

void configureDio(Dio dio, List<String> pinnedSha256Hashes) {
  if (pinnedSha256Hashes.isNotEmpty) {
    throw UnsupportedError(
      'Certificate pinning is not available for this platform.',
    );
  }
}
