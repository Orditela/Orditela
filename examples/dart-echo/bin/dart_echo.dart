// A derivative Orditela application in Dart. It declares only a
// CapManifest (./CAPMANIFEST), mounts a custom EffectHandler named
// "echo" through the Dart SDK, and completes an end-to-end perform
// through the runtime's trace → steer → ceiling → mount stack.
//
// Run: ORDITELA_BRIDGE=<path-to-orditela-bridge> dart pub get --offline
//      ORDITELA_BRIDGE=<path-to-orditela-bridge> dart run
import 'dart:convert';
import 'dart:io';

import 'package:orditela/orditela.dart';

Future<void> main() async {
  final bridgePath = Platform.environment['ORDITELA_BRIDGE'];
  if (bridgePath == null || bridgePath.isEmpty) {
    stderr.writeln('dart-echo: ORDITELA_BRIDGE is not set');
    exit(1);
  }
  final manifest = await File('CAPMANIFEST').readAsString();
  final bridge = await Bridge.start(bridgePath);
  try {
    await bridge.admit(manifest);
    // The only code the derivative app supplies: its custom handler.
    await bridge.mount('echo', mask([kindCallTool]), (kind, payload) {
      return HandlerAnswer.settle('pong:${utf8.decode(payload)}'.codeUnits);
    });
    final outcome = await bridge.perform(1, 1, 'call-tool', 'ping'.codeUnits);
    print('SETTLED ${utf8.decode(outcome)}');

    for (final span in await bridge.spans()) {
      final parts = span.split(' ');
      if (parts.length > 2) {
        print('SPAN ${parts[2]}'); // the W3C traceparent
      }
    }
  } finally {
    await bridge.close();
  }
}
