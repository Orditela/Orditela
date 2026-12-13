/// Dart SDK for the Orditela runtime. It speaks the orditela-bridge
/// line protocol over stdio: a derivative application declares a
/// CapManifest, mounts named custom effect handlers, and performs
/// effects through the runtime's trace, steer and ceiling stack. All
/// binary fields cross the bridge as lowercase hex, matching the Rust
/// and Go protocol surfaces.
library orditela;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

/// Effect-kind masks, mirroring `orditela_core::EffectKind::bit`.
const int kindCallModel = 1 << 0;
const int kindCallTool = 1 << 1;
const int kindReadWorkspace = 1 << 2;
const int kindWriteArtifact = 1 << 3;
const int kindRequestApproval = 1 << 4;
const int kindSpawnFrame = 1 << 5;
const int kindEmitMetric = 1 << 6;

/// The bitmask of the named kind tags.
int mask(List<int> kinds) => kinds.fold(0, (bits, kind) => bits | kind);

/// The adjudicated answer a mounted handler returns for one perform.
///
/// `deny` refuses the effect before any external dispatch; otherwise
/// `outcome` is the settled receipt payload.
final class HandlerAnswer {
  final Uint8List outcome;
  final bool deny;

  HandlerAnswer.settle(List<int> outcome)
      : outcome = Uint8List.fromList(outcome),
        deny = false;
  HandlerAnswer.deny()
      : outcome = Uint8List(0),
        deny = true;
}

/// A mounted custom effect handler: it receives the effect kind tag and
/// payload bytes and adjudicates the perform.
typedef EffectHandler = FutureOr<HandlerAnswer> Function(
    String kind, Uint8List payload);

class BridgeException implements Exception {
  final String message;
  const BridgeException(this.message);
  @override
  String toString() => 'BridgeException: $message';
}

/// A newline-delimited channel over the bridge child's stdout. At most
/// one dispatch is in flight, so a single pending-read queue suffices.
final class _Lines {
  final List<String> _ready = <String>[];
  final List<Completer<String>> _waiting = <Completer<String>>[];
  String _rest = '';
  Object? _error;

  _Lines(Stream<List<int>> stream) {
    utf8.decoder.bind(stream).listen(
      (chunk) {
        _rest += chunk;
        var split = _rest.indexOf('\n');
        while (split >= 0) {
          _deliver(_rest.substring(0, split));
          _rest = _rest.substring(split + 1);
          split = _rest.indexOf('\n');
        }
      },
      onError: (Object error) {
        _error = error;
        while (_waiting.isNotEmpty) {
          _waiting.removeAt(0).completeError(error);
        }
      },
    );
  }

  void _deliver(String line) {
    if (_waiting.isNotEmpty) {
      _waiting.removeAt(0).complete(line);
    } else {
      _ready.add(line);
    }
  }

  Future<String> next() {
    if (_ready.isNotEmpty) {
      return Future.value(_ready.removeAt(0));
    }
    if (_error != null) {
      return Future.error(_error!);
    }
    final completer = Completer<String>();
    _waiting.add(completer);
    return completer.future;
  }
}

/// A running `orditela-bridge` child process.
final class Bridge {
  final Process _process;
  final IOSink _stdin;
  final _Lines _lines;
  final Map<String, EffectHandler> _handlers = <String, EffectHandler>{};
  Future<void> _pending = Future.value();

  Bridge._(this._process, this._stdin, this._lines);

  /// Spawns the `orditela-bridge` executable at [path].
  static Future<Bridge> start(String path) async {
    final process = await Process.start(
      path,
      const [],
      mode: ProcessStartMode.normal,
    );
    process.stderr.drain<void>();
    return Bridge._(process, process.stdin, _Lines(process.stdout));
  }

  /// Terminates the bridge child.
  Future<void> close() async {
    await _stdin.close();
    await _process.exitCode;
  }

  /// Serializes protocol exchanges: the wire is strictly one request,
  /// one reply, and a dispatch relay must finish before the next call.
  Future<T> _serialized<T>(Future<T> Function() call) {
    final run = _pending.then((_) => call());
    _pending = run.then((_) {}, onError: (_) {});
    return run;
  }

  void _send(String line) {
    _stdin
      ..write(line)
      ..write('\n');
  }

  /// Admits a CapManifest document; the session permits exactly what it
  /// declares.
  Future<void> admit(String manifest) {
    return _serialized(() async {
      _send('ADMIT ${_hex(utf8.encode(manifest))}');
      final reply = await _lines.next();
      if (reply != 'OK') {
        throw BridgeException('admit refused: $reply');
      }
    });
  }

  /// Registers [handler] under [name] for the effect kinds set in
  /// [maskBits]. The manifest must declare `HANDLER <name>`.
  Future<void> mount(String name, int maskBits, EffectHandler handler) {
    return _serialized(() async {
      _send('MOUNT ${_hex(utf8.encode(name))} ${maskBits.toRadixString(16)}');
      final reply = await _lines.next();
      if (reply != 'OK') {
        throw BridgeException('mount refused: $reply');
      }
      _handlers[name] = handler;
    });
  }

  /// Runs one effect for [run]/[attempt] through the manifest stack and
  /// returns the settled outcome bytes.
  Future<Uint8List> perform(
      int run, int attempt, String kind, List<int> payload) {
    return _serialized(() async {
      _send('PERFORM $run $attempt $kind ${_hex(payload)}');
      for (;;) {
        final line = await _lines.next();
        final parts = line.split(' ');
        if (parts.length == 5 && parts[0] == 'DISPATCH') {
          await _dispatch(parts);
        } else if (parts.length >= 2 && parts[0] == 'SETTLED') {
          return _unhex(parts[1]);
        } else if (parts[0] == 'DENIED') {
          throw const BridgeException('effect denied');
        } else if (parts.length == 2 && parts[0] == 'YIELDED') {
          throw BridgeException('effect yielded: ${parts[1]}');
        } else if (parts[0] == 'INDOUBT') {
          throw const BridgeException('effect in doubt');
        } else {
          throw BridgeException('bridge error: $line');
        }
      }
    });
  }

  /// Answers one DISPATCH relay by invoking the mounted handler.
  Future<void> _dispatch(List<String> parts) async {
    final dseq = parts[1];
    final name = utf8.decode(_unhex(parts[2]));
    final payload = _unhex(parts[4]);
    final handler = _handlers[name];
    if (handler == null) {
      _send('DENY $dseq');
      return;
    }
    final answer = await handler(parts[3], payload);
    if (answer.deny) {
      _send('DENY $dseq');
    } else {
      _send('SETTLE $dseq ${_hex(answer.outcome)}');
    }
  }

  /// The session's encoded span records — the W3C traceparent causal
  /// chain — for inspection.
  Future<List<String>> spans() {
    return _serialized(() async {
      _send('SPANS');
      final spans = <String>[];
      for (;;) {
        final line = await _lines.next();
        if (line == 'END') {
          return spans;
        }
        spans.add(line);
      }
    });
  }
}

String _hex(List<int> bytes) => bytes
    .map((byte) => byte.toRadixString(16).padLeft(2, '0'))
    .join();

Uint8List _unhex(String text) {
  final bytes = Uint8List(text.length ~/ 2);
  for (var at = 0; at < text.length; at += 2) {
    bytes[at ~/ 2] = int.parse(text.substring(at, at + 2), radix: 16);
  }
  return bytes;
}
