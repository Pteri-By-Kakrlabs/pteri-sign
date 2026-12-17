import 'dart:convert';

import 'package:pteri_sdk/pteri_sdk.dart';

Future<void> main() async {
  // Create a wallet on the device. Show the phrase to the user once; never send it anywhere.
  final phrase = await generateMnemonic();
  final signer = await PteriSigner.fromMnemonic(phrase);
  print('address: ${signer.address}');

  // Plain signature: anyone can verify with address + message + signature.
  final sig = await signer.signMessage('I approve invoice #42');
  print('valid: ${await verifyMessage(signer.address, 'I approve invoice #42', sig)}');

  // Replay-protected envelope for an action.
  final signed = await signEnvelope(
    signer,
    jsonEncode({'action': 'transfer', 'amount': 5}),
    ttl: const Duration(seconds: 60),
    audience: 'api.example.com',
  );
  final body = signed.toJsonString(); // send this to your API

  final nonces = MemoryNonceStore();
  final first = await verifyEnvelope(body, audience: 'api.example.com', nonceStore: nonces);
  final again = await verifyEnvelope(body, audience: 'api.example.com', nonceStore: nonces);
  print('first: ${first.valid}, replay: ${again.reason?.code}'); // first: true, replay: REPLAYED
}
