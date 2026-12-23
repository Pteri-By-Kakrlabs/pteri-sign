// A small API that accepts only signed, unexpired, never-seen-before requests.
// Run: dart run example/server.dart
import 'dart:convert';
import 'dart:io';

import 'package:pteri_sdk/pteri_sdk.dart';

// The addresses allowed to call this API. This one is the public test wallet.
const allowed = {'ptb9f7e89cbc1ddc25ebb301586f53ab931a229bb9'};
final nonces = MemoryNonceStore(); // create once, not once per request

Future<void> main() async {
  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 3000);
  print('http://localhost:3000');
  await for (final request in server) {
    final body = await utf8.decodeStream(request);
    final result = await verifyEnvelope(
      body,
      audience: 'api.example.com',
      nonceStore: nonces,
    );

    if (!result.valid) {
      request.response.statusCode = 401;
      request.response.write(result.reason!.code);
    } else if (!allowed.contains(result.signer)) {
      // A valid signature says WHO is asking. You decide whether they are ALLOWED.
      request.response.statusCode = 403;
      request.response.write('NOT_ALLOWED');
    } else {
      final action = jsonDecode(result.envelope!.payload);
      print('do: $action');
      request.response.write('OK');
    }
    await request.response.close();
  }
}
