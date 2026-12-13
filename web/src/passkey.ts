// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
// WebAuthn helpers (BK-B27). They only convert JSON to the browser types and back; the server
// verifies. A passkey proves the user, never the device (BK-W3).
import { base64url } from "./encoding.ts";
import { PossessioError } from "./errors.ts";

type Json = Record<string, unknown>;
type Opts = { credentials?: CredentialsContainer | undefined; signal?: AbortSignal; usePlatformParser?: boolean };

const buf = (s: unknown): ArrayBuffer => {
  if (typeof s !== "string") throw new PossessioError("passkeyFailed", "expected base64url");
  return base64url.decode(s).slice().buffer as ArrayBuffer;
};
const b64 = (b: ArrayBuffer | null | undefined) => (b ? base64url.encode(b) : undefined);
const withIds = (list: unknown) => (Array.isArray(list) ? list.map((c: Json) => ({ ...c, id: buf(c.id) })) : undefined);

function defaultCredentials(): CredentialsContainer | undefined {
  return typeof navigator !== "undefined" ? navigator.credentials : undefined;
}

function platformParser(name: "parseCreationOptionsFromJSON" | "parseRequestOptionsFromJSON") {
  const pkc = (globalThis as unknown as { PublicKeyCredential?: Record<string, unknown> }).PublicKeyCredential;
  const fn = pkc?.[name];
  return typeof fn === "function" ? (fn as (o: Json) => unknown).bind(pkc) : null;
}

function creationOptions(o: Json, usePlatform: boolean): PublicKeyCredentialCreationOptions {
  const p = usePlatform ? platformParser("parseCreationOptionsFromJSON") : null;
  if (p) return p(o) as PublicKeyCredentialCreationOptions;
  const user = o.user as Json;
  const out: Json = { ...o, challenge: buf(o.challenge), user: { ...user, id: buf(user?.id) } };
  const exclude = withIds(o.excludeCredentials);
  if (exclude) out.excludeCredentials = exclude;
  return out as unknown as PublicKeyCredentialCreationOptions;
}

function requestOptions(o: Json, usePlatform: boolean): PublicKeyCredentialRequestOptions {
  const p = usePlatform ? platformParser("parseRequestOptionsFromJSON") : null;
  if (p) return p(o) as PublicKeyCredentialRequestOptions;
  const out: Json = { ...o, challenge: buf(o.challenge) };
  const allow = withIds(o.allowCredentials);
  if (allow) out.allowCredentials = allow;
  return out as unknown as PublicKeyCredentialRequestOptions;
}

function toJSON(cred: unknown): Json {
  const c = cred as Json & { toJSON?: () => Json; response: Json; getClientExtensionResults?: () => Json };
  if (typeof c.toJSON === "function") return c.toJSON();
  const r = c.response as Json & { getTransports?: () => string[] };
  const response: Json = { clientDataJSON: b64(r.clientDataJSON as ArrayBuffer) };
  if (r.attestationObject) {
    response.attestationObject = b64(r.attestationObject as ArrayBuffer);
    if (typeof r.getTransports === "function") response.transports = r.getTransports();
  } else {
    response.authenticatorData = b64(r.authenticatorData as ArrayBuffer);
    response.signature = b64(r.signature as ArrayBuffer);
    const uh = b64(r.userHandle as ArrayBuffer | null);
    if (uh !== undefined) response.userHandle = uh;
  }
  const out: Json = { id: c.id, rawId: b64(c.rawId as ArrayBuffer), type: c.type, response };
  if (c.authenticatorAttachment) out.authenticatorAttachment = c.authenticatorAttachment;
  out.clientExtensionResults = typeof c.getClientExtensionResults === "function" ? c.getClientExtensionResults() : {};
  return out;
}

function mapError(e: unknown): PossessioError {
  if (e instanceof PossessioError) return e;
  const name = (e as { name?: string })?.name;
  if (name === "NotAllowedError" || name === "AbortError") return new PossessioError("passkeyCancelled");
  return new PossessioError("passkeyFailed", name ?? "passkey failed");
}

function parseOptions(text: string): Json {
  try {
    return JSON.parse(text) as Json;
  } catch {
    throw new PossessioError("passkeyFailed", "options are not JSON");
  }
}

async function run(kind: "create" | "get", options: Json | string, opts: Opts): Promise<Json> {
  const credentials = "credentials" in opts ? opts.credentials : defaultCredentials();
  if (!credentials) throw new PossessioError("unsupported", "WebAuthn unavailable");
  const o = typeof options === "string" ? parseOptions(options) : options;
  if (o === null || typeof o !== "object" || Array.isArray(o)) throw new PossessioError("passkeyFailed", "options must be a JSON object");
  const usePlatform = opts.usePlatformParser ?? true;
  try {
    const cred = kind === "create"
      ? await credentials.create({ publicKey: creationOptions(o, usePlatform), ...(opts.signal ? { signal: opts.signal } : {}) })
      : await credentials.get({ publicKey: requestOptions(o, usePlatform), ...(opts.signal ? { signal: opts.signal } : {}) });
    if (!cred) throw new PossessioError("passkeyCancelled");
    return toJSON(cred);
  } catch (e) {
    throw mapError(e);
  }
}

/** Registers a passkey from the server's creation options (JSON) and returns the response as JSON. */
export function passkeyRegister(options: Json | string, opts: Opts = {}): Promise<Json> {
  return run("create", options, opts);
}

/** Signs in with a passkey from the server's request options (JSON) and returns the assertion as JSON. */
export function passkeyAuthenticate(options: Json | string, opts: Opts = {}): Promise<Json> {
  return run("get", options, opts);
}
