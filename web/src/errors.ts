// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0

/** Same codes as the native bindings (BK-B10, BK-B29). No error carries a token, proof, key or body. */
export type PossessioErrorCode =
  | "nativeModuleMissing"
  | "notConfigured"
  | "originNotAllowed"
  | "invalidUrl"
  | "noSession"
  | "keyLost"
  | "pinning"
  | "deviceClockSuspect"
  | "network"
  | "bodyTooLarge"
  | "attestationUnavailable"
  | "passkeyCancelled"
  | "passkeyFailed"
  | "unsupported";

export class PossessioError extends Error {
  readonly code: PossessioErrorCode;
  readonly host?: string;

  constructor(code: PossessioErrorCode, message: string = code, host?: string) {
    super(message);
    this.name = "PossessioError";
    this.code = code;
    if (host !== undefined) this.host = host;
  }
}
