import 'package:dio/dio.dart';

import 'configure_dio_stub.dart'
    if (dart.library.io) 'configure_dio_io.dart';

Dio createSecureDio({
  String? baseUrl,
  required List<String> pinnedSha256Hashes,
  required bool httpsOnly,
}) {
  final dio = Dio(BaseOptions(
    baseUrl: baseUrl ?? '',
    validateStatus: (status) => status != null && status >= 200 && status < 400,
  ));
  dio.interceptors.add(InterceptorsWrapper(
    onRequest: (options, handler) {
      if (options.uri.scheme != 'https') {
        if (httpsOnly) {
          handler.reject(DioException(
            requestOptions: options,
            error: 'HTTPS is required by EACD network policy',
          ));
          return;
        }
      }
      handler.next(options);
    },
  ));
  configureDio(dio, pinnedSha256Hashes);
  return dio;
}
