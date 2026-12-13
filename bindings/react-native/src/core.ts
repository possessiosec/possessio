// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
// Camada fina do React Native (spec/bindings.md §2). Não importa react-native, para ser testável
// fora do app; index.ts liga isto ao módulo nativo. Nada aqui assina, guarda chave ou vê proof.
import { fromBase64, toBase64, utf8Decode, utf8Encode } from "./encoding";

const CODES = [
  "nativeModuleMissing", "notConfigured", "originNotAllowed", "invalidUrl", "noSession", "keyLost", "pinning",
  "deviceClockSuspect", "network", "bodyTooLarge", "attestationUnavailable", "passkeyCancelled", "passkeyFailed", "unsupported",
] as const;

export type PossessioErrorCode = (typeof CODES)[number];

/** BK-B10: same codes on every platform; never a token, proof, key or body in it. */
export class PossessioError extends Error {
  static readonly codes: readonly PossessioErrorCode[] = CODES;
  readonly code: PossessioErrorCode;
  readonly host?: string;
  constructor(code: PossessioErrorCode, host?: string) {
    super(host ? `${code} (${host})` : code);
    this.name = "PossessioError";
    this.code = code;
    if (host) this.host = host;
  }
}

export const MAX_BODY_BYTES = 8 * 1024 * 1024;

export type KeyProtection = "secureEnclave" | "strongBox" | "trustedEnvironment" | "software";
export type SessionInfo = { jkt: string; protection: KeyProtection };
export type NativeHeader = [string, string];
export type NativeFetchRequest = {
  method: string;
  url: string;
  headers: NativeHeader[];
  bodyBase64: string | null;
  accessToken: string | null;
};
export type NativeFetchReply = { status: number; headers: NativeHeader[]; bodyBase64: string | null };
export type MtlsKey = { csrBase64: string; spkiS256: string; protection: KeyProtection; attestationChain: string[] };
export type InstalledCertificate = { x5tS256: string; notAfter: number };
export type AttestationResult = { format: "apple-appattest" | "android-key"; clientDataHash: string; evidence: string[]; keyId: string | null };

/** What the native module (Swift or Kotlin) offers. The same operations as Flutter's channel (BK-B13). */
export interface NativePossessio {
  startSession(): Promise<SessionInfo>;
  endSession(): Promise<void>;
  session(): Promise<SessionInfo | null>;
  fetch(request: NativeFetchRequest): Promise<NativeFetchReply>;
  createMtlsKey(generation: string, challenge: string | null): Promise<MtlsKey>;
  installCertificate(generation: string, chainBase64: string[]): Promise<InstalledCertificate>;
  deleteMtls(generation: string): Promise<void>;
  attest(challenge: string): Promise<AttestationResult>;
  passkeyRegister(optionsJson: string): Promise<string>;
  passkeyAuthenticate(optionsJson: string): Promise<string>;
  resetConnections(): Promise<void>;
}

export type HeadersInit = Record<string, string> | [string, string][] | { forEach(cb: (value: string, name: string) => void): void };

export type PossessioRequestInit = {
  method?: string;
  headers?: HeadersInit;
  /** string (UTF-8), Uint8Array or ArrayBuffer. Streams, Blob and FormData are not supported (BK-B7). */
  body?: string | Uint8Array | ArrayBuffer | null;
  /** The access token; the native side writes `Authorization: DPoP <token>` and computes `ath` (BK-B6). */
  accessToken?: string;
};

export class PossessioHeaders {
  private readonly map = new Map<string, string>();
  constructor(list: NativeHeader[]) {
    for (const [n, v] of list) {
      const k = n.toLowerCase();
      const prev = this.map.get(k);
      this.map.set(k, prev === undefined ? v : `${prev}, ${v}`);
    }
  }
  get(name: string): string | null { return this.map.get(name.toLowerCase()) ?? null; }
  has(name: string): boolean { return this.map.has(name.toLowerCase()); }
  entries(): IterableIterator<[string, string]> { return this.map.entries(); }
  toObject(): Record<string, string> { return Object.fromEntries(this.map); }
}

export class PossessioResponse {
  readonly status: number;
  readonly headers: PossessioHeaders;
  private readonly body: Uint8Array;
  constructor(reply: NativeFetchReply) {
    this.status = reply.status;
    this.headers = new PossessioHeaders(reply.headers ?? []);
    this.body = reply.bodyBase64 ? fromBase64(reply.bodyBase64) : new Uint8Array(0);
  }
  get ok(): boolean { return this.status >= 200 && this.status < 300; }
  async bytes(): Promise<Uint8Array> { return this.body.slice(); }
  async arrayBuffer(): Promise<ArrayBuffer> { return this.body.slice().buffer as ArrayBuffer; }
  async text(): Promise<string> { return utf8Decode(this.body); }
  async json<T = unknown>(): Promise<T> { return JSON.parse(await this.text()) as T; }
}

function headerList(init: HeadersInit | undefined): NativeHeader[] {
  const out: NativeHeader[] = [];
  const add = (n: string, v: string) => {
    const k = n.toLowerCase();
    if (k === "dpop" || k === "authorization") return; // BK-B6
    out.push([k, String(v)]);
  };
  if (!init) return out;
  if (Array.isArray(init)) init.forEach(([n, v]) => add(n, v));
  else if (typeof (init as { forEach?: unknown }).forEach === "function") (init as { forEach(cb: (v: string, n: string) => void): void }).forEach((v, n) => add(n, v));
  else Object.entries(init).forEach(([n, v]) => add(n, v));
  return out;
}

function bodyBytes(body: PossessioRequestInit["body"]): Uint8Array | null {
  if (body === undefined || body === null) return null;
  if (typeof body === "string") return utf8Encode(body);
  if (body instanceof Uint8Array) return body;
  if (body instanceof ArrayBuffer) return new Uint8Array(body);
  throw new PossessioError("unsupported");
}

function mapError(e: unknown): PossessioError {
  if (e instanceof PossessioError) return e;
  const code = (e as { code?: unknown })?.code;
  const host = (e as { userInfo?: { host?: unknown } })?.userInfo?.host;
  const known = typeof code === "string" && (CODES as readonly string[]).includes(code);
  return new PossessioError(known ? (code as PossessioErrorCode) : "unsupported", typeof host === "string" ? host : undefined);
}

const pick = <T extends object, K extends keyof T>(o: T, keys: K[]): Pick<T, K> =>
  Object.fromEntries(keys.map((k) => [k, o[k]])) as Pick<T, K>;

/**
 * The binding. `native` is null when the module is not linked (Expo Go, missing pod): every call then
 * fails with `nativeModuleMissing` and nothing falls back to `fetch` (BK-B4).
 */
export function createPossessio(native: NativePossessio | null) {
  const call = async <T>(fn: (n: NativePossessio) => Promise<T>): Promise<T> => {
    if (!native) throw new PossessioError("nativeModuleMissing");
    try {
      return await fn(native);
    } catch (e) {
      throw mapError(e);
    }
  };

  return {
    /** New DPoP key for a new login (BK-B11). Send `jkt` as `dpop_jkt` (BK-W1). */
    startSession: async (): Promise<SessionInfo> => pick(await call((n) => n.startSession()), ["jkt", "protection"]),
    endSession: (): Promise<void> => call((n) => n.endSession()),
    session: async (): Promise<SessionInfo | null> => {
      const s = await call((n) => n.session());
      return s ? pick(s, ["jkt", "protection"]) : null;
    },

    /** The only way to reach a protected API: TLS, mTLS and DPoP run natively (BK-B2). */
    fetch: async (url: string, init: PossessioRequestInit = {}): Promise<PossessioResponse> => {
      const bytes = bodyBytes(init.body);
      if (bytes && bytes.length > MAX_BODY_BYTES) throw new PossessioError("bodyTooLarge");
      const request: NativeFetchRequest = {
        method: (init.method ?? "GET").toUpperCase(),
        url,
        headers: headerList(init.headers),
        bodyBase64: bytes ? toBase64(bytes) : null,
        accessToken: init.accessToken ?? null,
      };
      return new PossessioResponse(await call((n) => n.fetch(request)));
    },

    mtls: {
      /** Creates the mTLS key natively and returns the CSR (BK-B12). `challenge` turns on Key Attestation on Android. */
      createKey: async (generation: string, challenge: string | null = null): Promise<MtlsKey> =>
        pick(await call((n) => n.createMtlsKey(generation, challenge)), ["csrBase64", "spkiS256", "protection", "attestationChain"]),
      installCertificate: async (generation: string, chainBase64: string[]): Promise<InstalledCertificate> =>
        pick(await call((n) => n.installCertificate(generation, chainBase64)), ["x5tS256", "notAfter"]),
      delete: (generation: string): Promise<void> => call((n) => n.deleteMtls(generation)),
    },

    /** App Attest or Key Attestation bound to the session (BK-B8). */
    attest: async (challenge: string): Promise<AttestationResult> =>
      pick(await call((n) => n.attest(challenge)), ["format", "clientDataHash", "evidence", "keyId"]),

    passkey: {
      register: async (options: string | object): Promise<string> =>
        call((n) => n.passkeyRegister(typeof options === "string" ? options : JSON.stringify(options))),
      authenticate: async (options: string | object): Promise<string> =>
        call((n) => n.passkeyAuthenticate(typeof options === "string" ? options : JSON.stringify(options))),
    },

    /** After renewing or revoking the certificate (BK-M1). */
    resetConnections: (): Promise<void> => call((n) => n.resetConnections()),
  };
}

export type Possessio = ReturnType<typeof createPossessio>;
