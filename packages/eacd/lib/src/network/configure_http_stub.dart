import 'package:http/http.dart' as http;

http.Client configureHttp(List<String> pinnedSha256Hashes) {
  if (pinnedSha256Hashes.isNotEmpty) {
    throw UnsupportedError(
      'Certificate pinning is not available for this platform.',
    );
  }
  return http.Client();
}
