// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
/// Possessio for Flutter (iOS and Android). Configure the native side first: the allowed origins
/// live in `PossessioPlugin.configure` (Swift) or `PossessioPlugin.bridge` (Kotlin), never in Dart (BK-B3).
///
/// Only [Possessio.fetch] presents the client certificate and the DPoP proof. `dart:io`, `package:http`,
/// `dio`, `Image.network` and `WebSocket` do not, and cannot: `SecurityContext.usePrivateKey` needs the
/// private key bytes, which a hardware key never gives.
library;

import 'package:flutter/services.dart';

import 'src/core.dart';

export 'src/core.dart';

/// The method channel to the native plugin.
class MethodChannelPossessio implements PossessioChannel {
  const MethodChannelPossessio([this.channel = const MethodChannel('dev.possessio/bridge')]);
  final MethodChannel channel;

  @override
  Future<Object?> invoke(String method, Map<String, Object?> args) async {
    try {
      return await channel.invokeMethod<Object?>(method, args);
    } on MissingPluginException {
      // BK-B4: never fall back to dart:io.
      throw const PossessioChannelError('nativeModuleMissing');
    } on PlatformException catch (e) {
      final d = e.details;
      final host = d is Map ? d['host'] : null;
      throw PossessioChannelError(e.code, host: host is String ? host : null);
    }
  }
}

/// The default binding over the plugin's method channel.
Possessio possessio() => Possessio(channel: const MethodChannelPossessio());
