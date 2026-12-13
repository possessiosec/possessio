// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
// Camada fina do Flutter (spec/bindings.md §2). Nada aqui assina, guarda chave ou vê proof: o
// canal leva a requisição ao Swift ou ao Kotlin, que fazem TLS, mTLS e DPoP (BK-B1, BK-B2).
import 'dart:convert';
import 'dart:typed_data';

/// BK-B10: same codes on every platform.
enum PossessioErrorCode {
  nativeModuleMissing,
  notConfigured,
  originNotAllowed,
  invalidUrl,
  noSession,
  keyLost,
  pinning,
  deviceClockSuspect,
  network,
  bodyTooLarge,
  attestationUnavailable,
  passkeyCancelled,
  passkeyFailed,
  unsupported,
}

/// Never carries a token, proof, key or body.
class PossessioError implements Exception {
  const PossessioError(this.code, {this.host});
  final PossessioErrorCode code;
  final String? host;
  @override
  String toString() => host == null ? 'PossessioError(${code.name})' : 'PossessioError(${code.name}, $host)';
}

/// Error as the channel reports it: only a code and, for pinning, the host.
class PossessioChannelError implements Exception {
  const PossessioChannelError(this.code, {this.host});
  final String code;
  final String? host;
}

/// The platform side. [MethodChannelPossessio] in apps; a fake in tests.
abstract interface class PossessioChannel {
  Future<Object?> invoke(String method, Map<String, Object?> args);
}

const maxBodyBytes = 8 * 1024 * 1024;

class SessionInfo {
  const SessionInfo(this.jkt, this.protection);
  final String jkt;

  /// secureEnclave, strongBox, trustedEnvironment or software.
  final String protection;
  Map<String, Object?> toMap() => {'jkt': jkt, 'protection': protection};
}

class MtlsKey {
  const MtlsKey(this.csr, this.spkiS256, this.protection, this.attestationChain);
  final Uint8List csr;
  final String spkiS256;
  final String protection;
  final List<Uint8List> attestationChain;
}

class InstalledCertificate {
  const InstalledCertificate(this.x5tS256, this.notAfter);
  final String x5tS256;
  final DateTime notAfter;
}

class AttestationResult {
  const AttestationResult(this.format, this.clientDataHash, this.evidence, this.keyId);
  final String format;
  final String clientDataHash;
  final List<String> evidence;
  final String? keyId;
  Map<String, Object?> toMap() => {'format': format, 'clientDataHash': clientDataHash, 'evidence': evidence, 'keyId': keyId};
}

class PossessioResponse {
  PossessioResponse._(this.status, this.headers, this.bodyBytes);
  final int status;

  /// Lower-case names.
  final Map<String, String> headers;
  final Uint8List bodyBytes;
  bool get ok => status >= 200 && status < 300;
  String get body => utf8.decode(bodyBytes, allowMalformed: true);
  Object? json() => jsonDecode(body);
}

PossessioError _map(Object e) {
  if (e is PossessioError) return e;
  if (e is PossessioChannelError) {
    final code = PossessioErrorCode.values.where((c) => c.name == e.code).firstOrNull ?? PossessioErrorCode.unsupported;
    return PossessioError(code, host: e.host);
  }
  return const PossessioError(PossessioErrorCode.unsupported);
}

T _as<T>(Object? v) {
  if (v is T) return v;
  throw const PossessioError(PossessioErrorCode.unsupported);
}

Map<String, Object?> _map0(Object? v) => _as<Map<Object?, Object?>>(v).map((k, v) => MapEntry(k as String, v));

class Possessio {
  Possessio({required PossessioChannel channel}) : _channel = channel;
  final PossessioChannel _channel;

  late final mtls = PossessioMtls._(this);
  late final passkey = PossessioPasskey._(this);

  Future<Object?> _call(String method, [Map<String, Object?> args = const {}]) async {
    try {
      return await _channel.invoke(method, args);
    } catch (e) {
      throw _map(e);
    }
  }

  /// New DPoP key for a new login (BK-B11). Send `jkt` as `dpop_jkt` (BK-W1).
  Future<SessionInfo> startSession() async {
    final m = _map0(await _call('startSession'));
    return SessionInfo(_as<String>(m['jkt']), _as<String>(m['protection']));
  }

  Future<void> endSession() => _call('endSession');

  Future<SessionInfo?> session() async {
    final r = await _call('session');
    if (r == null) return null;
    final m = _map0(r);
    return SessionInfo(_as<String>(m['jkt']), _as<String>(m['protection']));
  }

  /// The only way to reach a protected API. `body` is a String (UTF-8) or bytes; streams are not
  /// supported (BK-B7). `DPoP` and `Authorization` headers are dropped: pass the token as [accessToken] (BK-B6).
  Future<PossessioResponse> fetch(String url,
      {String method = 'GET', Map<String, String>? headers, Object? body, String? accessToken}) async {
    final Uint8List? bytes = switch (body) {
      null => null,
      String s => utf8.encode(s),
      Uint8List b => b,
      List<int> l => Uint8List.fromList(l),
      _ => throw const PossessioError(PossessioErrorCode.unsupported),
    };
    if (bytes != null && bytes.length > maxBodyBytes) throw const PossessioError(PossessioErrorCode.bodyTooLarge);
    final list = <List<String>>[];
    headers?.forEach((n, v) {
      final k = n.toLowerCase();
      if (k != 'dpop' && k != 'authorization') list.add([k, v]);
    });
    final reply = _map0(await _call('fetch', {
      'method': method.toUpperCase(),
      'url': url,
      'headers': list,
      'bodyBase64': bytes == null ? null : base64.encode(bytes),
      'accessToken': accessToken,
    }));
    final h = <String, String>{};
    for (final pair in _as<List<Object?>>(reply['headers'] ?? const <Object?>[])) {
      final p = _as<List<Object?>>(pair);
      final k = _as<String>(p[0]).toLowerCase();
      final v = _as<String>(p[1]);
      h[k] = h.containsKey(k) ? '${h[k]}, $v' : v;
    }
    final b = reply['bodyBase64'];
    return PossessioResponse._(_as<int>(reply['status']), h, b == null ? Uint8List(0) : base64.decode(_as<String>(b)));
  }

  /// App Attest or Key Attestation bound to the session (BK-B8).
  Future<AttestationResult> attest(String challenge) async {
    final m = _map0(await _call('attest', {'challenge': challenge}));
    return AttestationResult(_as<String>(m['format']), _as<String>(m['clientDataHash']),
        _as<List<Object?>>(m['evidence']).map(_as<String>).toList(), m['keyId'] as String?);
  }

  /// After renewing or revoking the certificate (BK-M1).
  Future<void> resetConnections() => _call('resetConnections');
}

class PossessioMtls {
  PossessioMtls._(this._p);
  final Possessio _p;

  /// Creates the key natively and returns the CSR (BK-B12). `challenge` turns on Key Attestation on Android.
  Future<MtlsKey> createKey(String generation, {String? challenge}) async {
    final m = _map0(await _p._call('createMtlsKey', {'generation': generation, 'challenge': challenge}));
    return MtlsKey(base64.decode(_as<String>(m['csrBase64'])), _as<String>(m['spkiS256']), _as<String>(m['protection']),
        _as<List<Object?>>(m['attestationChain'] ?? const <Object?>[]).map((e) => base64.decode(_as<String>(e))).toList());
  }

  Future<InstalledCertificate> installCertificate(String generation, List<Uint8List> chain) async {
    final m = _map0(await _p._call('installCertificate', {'generation': generation, 'chain': chain.map(base64.encode).toList()}));
    return InstalledCertificate(
        _as<String>(m['x5tS256']), DateTime.fromMillisecondsSinceEpoch(_as<num>(m['notAfter']).toInt() * 1000, isUtc: true));
  }

  Future<void> delete(String generation) => _p._call('deleteMtls', {'generation': generation});
}

class PossessioPasskey {
  PossessioPasskey._(this._p);
  final Possessio _p;

  /// Server's WebAuthn creation options (JSON) in, platform response (JSON) out (BK-B9).
  Future<String> register(String optionsJson) async => _as<String>(await _p._call('passkeyRegister', {'optionsJson': optionsJson}));

  Future<String> authenticate(String optionsJson) async =>
      _as<String>(await _p._call('passkeyAuthenticate', {'optionsJson': optionsJson}));
}
