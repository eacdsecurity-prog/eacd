import 'package:http/http.dart' as http;

import 'configure_http_stub.dart'
    if (dart.library.io) 'configure_http_io.dart';

http.Client createSecureHttpClient({
  required List<String> pinnedSha256Hashes,
  required bool httpsOnly,
}) {
  http.Client client = configureHttp(pinnedSha256Hashes);
  if (!httpsOnly) return client;
  return _HttpsOnlyClient(client);
}

class _HttpsOnlyClient extends http.BaseClient {
  final http.Client inner;

  _HttpsOnlyClient(this.inner);

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) {
    if (request.url.scheme != 'https') {
      return Future.error(
        StateError('HTTPS is required by EACD network policy'),
      );
    }
    return inner.send(request);
  }

  @override
  void close() => inner.close();
}
