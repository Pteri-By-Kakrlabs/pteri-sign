// Sends the same signed request twice. The second one is refused.
// Run example/server.dart first, then: dart run example/client.dart
import 'dart:convert';
import 'dart:io';

import 'package:pteri_sdk/pteri_sdk.dart';

Future<void> main() async {
  // Public test wallet. Never use it for anything real.
  final signer = await PteriSigner.fromMnemonic('${'abandon ' * 11}about');

  final signed = await signEnvelope(
    signer,
    jsonEncode({'action': 'transfer', 'amount': 5}),
    audience: 'api.example.com', // must match the server
    ttl: const Duration(seconds: 60),
  );

  final client = HttpClient();
  for (var i = 0; i < 2; i++) {
    final request = await client.post('127.0.0.1', 3000, '/do');
    request.headers.contentType = ContentType.json;
    request.write(signed.toJsonString());
    final response = await request.close();
    print('${response.statusCode} ${await utf8.decodeStream(response)}');
  }
  client.close();
}
