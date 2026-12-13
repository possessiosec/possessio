// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
// Camada Dart contra spec/contract/bridge-cases.json (BK-B13), com um canal nativo falso.
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:possessio_flutter/possessio.dart';

final spec = jsonDecode(File('../../spec/contract/bridge-cases.json').readAsStringSync()) as Map<String, dynamic>;

class FakeChannel implements PossessioChannel {
  FakeChannel(this.c);
  final Map<String, dynamic> c;
  final calls = <Map<String, dynamic>>[];

  @override
  Future<Object?> invoke(String method, Map<String, Object?> args) async {
    if (c['moduleMissing'] == true) throw const PossessioChannelError('nativeModuleMissing');
    calls.add({'op': method, 'args': args});
    final r = c['nativeReply'] as Map<String, dynamic>?;
    if (r == null) throw StateError('native should not be called');
    final err = r['error'] as Map<String, dynamic>?;
    if (err != null) throw PossessioChannelError(err['code'] as String, host: err['host'] as String?);
    return r['ok'];
  }
}

Object? body(Map<String, dynamic>? b) {
  if (b == null) return null;
  if (b.containsKey('text')) return b['text'];
  if (b.containsKey('bytesBase64')) return base64.decode(b['bytesBase64'] as String);
  if (b.containsKey('zeroBytes')) return Uint8List(b['zeroBytes'] as int);
  throw StateError('unknown body');
}

Future<Object?> run(Possessio p, Map<String, dynamic> call) async {
  switch (call['op']) {
    case 'fetch':
      final init = call['init'] as Map<String, dynamic>;
      final r = await p.fetch(call['url'] as String,
          method: init['method'] as String? ?? 'GET',
          headers: (init['headers'] as Map<String, dynamic>?)?.map((k, v) => MapEntry(k, v as String)),
          body: body(init['body'] as Map<String, dynamic>?),
          accessToken: init['accessToken'] as String?);
      return {'status': r.status, 'headers': r.headers, 'bodyText': r.body};
    case 'startSession':
      return (await p.startSession()).toMap();
    case 'attest':
      return (await p.attest(call['challenge'] as String)).toMap();
    case 'passkeyAuthenticate':
      return p.passkey.authenticate(call['optionsJson'] as String);
  }
  throw StateError('op');
}

void main() {
  test('error codes are the ones the layer knows', () {
    expect((spec['errorCodes'] as List).toSet(), PossessioErrorCode.values.map((e) => e.name).toSet());
  });

  for (final c in (spec['cases'] as List).cast<Map<String, dynamic>>()) {
    test(c['id'] as String, () async {
      final ch = FakeChannel(c);
      final p = Possessio(channel: ch);
      Object? result;
      PossessioError? error;
      try {
        result = await run(p, c['call'] as Map<String, dynamic>);
      } on PossessioError catch (e) {
        error = e;
      }
      final expectNative = c['expectNative'];
      expect(jsonDecode(jsonEncode(ch.calls)), expectNative == null ? <Object>[] : [expectNative]);
      final exp = c['expect'] as Map<String, dynamic>;
      if (exp['error'] != null) {
        final e = exp['error'] as Map<String, dynamic>;
        expect(error, isNotNull);
        expect(error!.code.name, e['code']);
        if (e['host'] != null) expect(error.host, e['host']);
      } else {
        expect(error, isNull);
        expect(jsonDecode(jsonEncode(result)), exp['ok']);
      }
    });
  }

  group('MethodChannel', () {
    TestWidgetsFlutterBinding.ensureInitialized();
    const name = 'dev.possessio/bridge';

    test('BK-B4: no plugin means nativeModuleMissing, not a fallback', () async {
      final p = Possessio(channel: MethodChannelPossessio(const MethodChannel(name)));
      expect(() => p.fetch('https://api.example.com/a'),
          throwsA(isA<PossessioError>().having((e) => e.code, 'code', PossessioErrorCode.nativeModuleMissing)));
    });

    test('PlatformException code and host reach Dart, the message does not', () async {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(const MethodChannel(name), (call) async {
        throw PlatformException(code: 'pinning', message: 'secret detail', details: {'host': 'api.example.com'});
      });
      final p = Possessio(channel: MethodChannelPossessio(const MethodChannel(name)));
      try {
        await p.fetch('https://api.example.com/a', accessToken: 'secret-token');
        fail('should throw');
      } on PossessioError catch (e) {
        expect(e.code, PossessioErrorCode.pinning);
        expect(e.host, 'api.example.com');
        expect(e.toString(), isNot(contains('secret')));
      }
    });

    test('a reply goes through the standard codec', () async {
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.setMockMethodCallHandler(const MethodChannel(name), (call) async {
        expect(call.method, 'fetch');
        final args = call.arguments as Map;
        expect(args['headers'], [
          ['x-a', '1']
        ]);
        return {
          'status': 200,
          'headers': [
            ['Content-Type', 'text/plain']
          ],
          'bodyBase64': base64.encode(utf8.encode('olá')),
        };
      });
      final p = Possessio(channel: MethodChannelPossessio(const MethodChannel(name)));
      final r = await p.fetch('https://api.example.com/a', headers: {'X-A': '1', 'DPoP': 'x'});
      expect(r.status, 200);
      expect(r.headers['content-type'], 'text/plain');
      expect(r.body, 'olá');
    });
  });
}
