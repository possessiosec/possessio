// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
// Chave da sessão no navegador (BK-B20, BK-B25) e helpers de passkey (BK-B27).
import { describe, expect, spyOn, test } from "bun:test";
import {
  base64url,
  createProof,
  MemoryKeyStorage,
  passkeyAuthenticate,
  passkeyRegister,
  P256_WARNING,
  PossessioError,
  WebSession,
} from "../src/index.ts";

describe("BK-B20 non-extractable key", () => {
  test("startSession makes a key that JavaScript cannot export", async () => {
    const s = new WebSession({ storage: new MemoryKeyStorage() });
    const info = await s.startSession();
    expect(info.protection).toBe("browser");
    expect(info.jkt).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const key = await s.current();
    expect(key!.privateKey.extractable).toBe(false);
    await expect(crypto.subtle.exportKey("jwk", key!.privateKey)).rejects.toThrow();
    await expect(crypto.subtle.exportKey("pkcs8", key!.privateKey)).rejects.toThrow();
  });

  test("S-0064: P-384 (ES384) by default; P-256 only by choice, with a warning", async () => {
    const warn = spyOn(console, "warn").mockImplementation(() => {});
    const w = new WebSession({ storage: new MemoryKeyStorage(), curve: "P-256" });
    await w.startSession();
    expect((await w.current())!.jwk.crv).toBe("P-256");
    expect(warn).toHaveBeenCalledWith(P256_WARNING);
    warn.mockClear();
    const s = new WebSession({ storage: new MemoryKeyStorage() });
    expect(warn).not.toHaveBeenCalled();
    warn.mockRestore();
    await s.startSession();
    const key = (await s.current())!;
    expect(key.jwk.crv).toBe("P-384");
    expect(key.privateKey.extractable).toBe(false);
    const h = JSON.parse(new TextDecoder().decode(base64url.decode((await createProof(key, { method: "GET", url: "https://api.example.com/x" })).split(".")[0]!)));
    expect(h.alg).toBe("ES384");
    expect(() => new WebSession({ storage: new MemoryKeyStorage(), curve: "P-521" as never })).toThrow(PossessioError);
  });

  test("S-0064 (ST-904): a P-256 session started before the switch keeps signing ES256; the next login moves to P-384", async () => {
    const storage = new MemoryKeyStorage();
    const warn = spyOn(console, "warn").mockImplementation(() => {});
    await new WebSession({ storage, curve: "P-256" }).startSession();
    warn.mockRestore();
    // the app updates to the default (P-384): the stored session is not dropped, and the proof follows the key
    const upgraded = new WebSession({ storage });
    const old = (await upgraded.current())!;
    expect(old.jwk.crv).toBe("P-256");
    const alg = async (k: typeof old) =>
      JSON.parse(new TextDecoder().decode(base64url.decode((await createProof(k, { method: "GET", url: "https://api.example.com/x" })).split(".")[0]!))).alg;
    expect(await alg(old)).toBe("ES256");
    await upgraded.startSession();
    const fresh = (await upgraded.current())!;
    expect(fresh.jwk.crv).toBe("P-384");
    expect(await alg(fresh)).toBe("ES384");
  });

  test("the key survives a reload through the storage", async () => {
    const storage = new MemoryKeyStorage();
    const a = await new WebSession({ storage }).startSession();
    const again = await new WebSession({ storage }).current();
    expect(again!.jkt).toBe(a.jkt);
  });
});

describe("BK-B25 one key per login session", () => {
  test("startSession replaces the key, endSession deletes it", async () => {
    const storage = new MemoryKeyStorage();
    const s = new WebSession({ storage });
    const a = await s.startSession();
    const b = await s.startSession();
    expect(a.jkt).not.toBe(b.jkt);
    await s.endSession();
    expect(await s.current()).toBeNull();
  });

  test("storage that lost the key reports keyLost when a session was expected", async () => {
    const storage = new MemoryKeyStorage();
    const s = new WebSession({ storage });
    await s.startSession();
    storage.clear();
    const err = await s.requireCurrent().catch((e) => e);
    expect(err).toBeInstanceOf(PossessioError);
    expect(err.code).toBe("keyLost");
  });
});

describe("BK-B27 passkey helpers", () => {
  const bytes = (...b: number[]) => new Uint8Array(b).buffer;
  const fakeCredential = (kind: "create" | "get") => ({
    id: "AQID",
    rawId: bytes(1, 2, 3),
    type: "public-key",
    authenticatorAttachment: "platform",
    getClientExtensionResults: () => ({}),
    response:
      kind === "create"
        ? { clientDataJSON: bytes(4), attestationObject: bytes(5), getTransports: () => ["internal"] }
        : { clientDataJSON: bytes(4), authenticatorData: bytes(6), signature: bytes(7), userHandle: bytes(8) },
  });

  test("register converts base64url fields to buffers and the response back to JSON", async () => {
    let got: CredentialCreationOptions | undefined;
    const credentials = { create: async (o: CredentialCreationOptions) => { got = o; return fakeCredential("create"); }, get: async () => null };
    const json = await passkeyRegister(
      { challenge: "Y2g", rp: { id: "example.com", name: "Example" }, user: { id: "dXNlcg", name: "u", displayName: "U" },
        pubKeyCredParams: [{ type: "public-key", alg: -7 }], excludeCredentials: [{ type: "public-key", id: "AQID" }] },
      { credentials: credentials as unknown as CredentialsContainer, usePlatformParser: false },
    );
    const pk = got!.publicKey!;
    expect(new Uint8Array(pk.challenge as ArrayBuffer)).toEqual(base64url.decode("Y2g"));
    expect(new Uint8Array(pk.user.id as ArrayBuffer)).toEqual(base64url.decode("dXNlcg"));
    expect(new Uint8Array(pk.excludeCredentials![0]!.id as ArrayBuffer)).toEqual(new Uint8Array([1, 2, 3]));
    expect(json).toEqual({
      id: "AQID", rawId: "AQID", type: "public-key", authenticatorAttachment: "platform", clientExtensionResults: {},
      response: { clientDataJSON: "BA", attestationObject: "BQ", transports: ["internal"] },
    });
  });

  test("authenticate returns assertion JSON", async () => {
    const credentials = { get: async () => fakeCredential("get"), create: async () => null };
    const json = await passkeyAuthenticate({ challenge: "Y2g", rpId: "example.com", allowCredentials: [{ type: "public-key", id: "AQID" }] },
      { credentials: credentials as unknown as CredentialsContainer, usePlatformParser: false });
    expect(json.response).toEqual({ clientDataJSON: "BA", authenticatorData: "Bg", signature: "Bw", userHandle: "CA" });
  });

  test("user cancel maps to passkeyCancelled, other failures to passkeyFailed", async () => {
    const cancel = { get: async () => { throw new DOMException("x", "NotAllowedError"); } };
    const broken = { get: async () => { throw new DOMException("x", "SecurityError"); } };
    const opts = { challenge: "Y2g" };
    expect((await passkeyAuthenticate(opts, { credentials: cancel as unknown as CredentialsContainer }).catch((e) => e)).code).toBe("passkeyCancelled");
    expect((await passkeyAuthenticate(opts, { credentials: broken as unknown as CredentialsContainer }).catch((e) => e)).code).toBe("passkeyFailed");
  });

  // Achado no Chromium real (CDP WebAuthn): opções em texto inválido escapavam como SyntaxError (BK-B29).
  test("options that are not JSON fail with passkeyFailed, without calling the authenticator", async () => {
    let called = false;
    const creds = { get: async () => { called = true; return null; }, create: async () => { called = true; return null; } };
    for (const bad of ["{not json", "[]", "null", "\"x\""]) {
      const e1 = await passkeyAuthenticate(bad, { credentials: creds as unknown as CredentialsContainer }).catch((e) => e);
      expect(e1).toBeInstanceOf(PossessioError);
      expect(e1.code).toBe("passkeyFailed");
      const e2 = await passkeyRegister(bad, { credentials: creds as unknown as CredentialsContainer }).catch((e) => e);
      expect(e2).toBeInstanceOf(PossessioError);
      expect(e2.code).toBe("passkeyFailed");
    }
    expect(called).toBe(false);
  });

  test("no WebAuthn in this environment", async () => {
    expect((await passkeyAuthenticate({ challenge: "Y2g" }, { credentials: undefined }).catch((e) => e)).code).toBe("unsupported");
  });
});
