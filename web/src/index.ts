// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
// @possessio/web: DPoP for the browser with a non-extractable WebCrypto key (spec/bindings.md §3).
// No mTLS and no attestation here: a browser cannot give either with a device key (BK-B23, BK-B28).
export { PossessioError, type PossessioErrorCode } from "./errors.ts";
export { base64url } from "./encoding.ts";
export {
  ath,
  attestationClientDataHash,
  createProof,
  htu,
  importSessionKeyForTests,
  originOf,
  publicJwk,
  thumbprint,
  CURVES,
  type Curve,
  type EcPublicJwk,
  type ProofInput,
  type SessionKey,
} from "./dpop.ts";
export { IndexedDBKeyStorage, MemoryKeyStorage, P256_WARNING, WebSession, type KeyStorage, type SessionInfo } from "./session.ts";
export { classifyChallenge, parseImfFixdate, PossessioWebClient, type PossessioRequestInit, type WebClientOptions } from "./client.ts";
export { passkeyAuthenticate, passkeyRegister } from "./passkey.ts";
export {
  behaviorHeader,
  challengeBits,
  leadingZeroBits,
  solveChallenge,
  type BehaviorProvider,
  type BehaviorScore,
} from "./challenge.ts";
