// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
// Camada JS do React Native contra spec/contract/bridge-cases.json (BK-B13), com um módulo nativo falso.
import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { createPossessio, type NativePossessio, PossessioError } from "../src/core.ts";

const spec = JSON.parse(readFileSync(join(import.meta.dir, "../../../spec/contract/bridge-cases.json"), "utf8"));

type Case = {
  id: string;
  call: Record<string, any>;
  moduleMissing?: boolean;
  expectNative: { op: string; args: Record<string, unknown> } | null;
  nativeReply: { ok?: unknown; error?: { code: string; host?: string } } | null;
  expect: { ok?: any; error?: { code: string; host?: string } };
};

function fakeNative(c: Case) {
  const calls: { op: string; args: Record<string, unknown> }[] = [];
  const answer = async (op: string, args: Record<string, unknown>) => {
    calls.push({ op, args });
    const r = c.nativeReply;
    if (!r) throw new Error("native should not be called");
    if (r.error) throw Object.assign(new Error("native error with no secrets"), { code: r.error.code, userInfo: { host: r.error.host } });
    return r.ok as any;
  };
  const native: NativePossessio = {
    startSession: () => answer("startSession", {}),
    endSession: () => answer("endSession", {}),
    session: () => answer("session", {}),
    fetch: (req) => answer("fetch", req as unknown as Record<string, unknown>),
    createMtlsKey: (generation, challenge) => answer("createMtlsKey", { generation, challenge }),
    installCertificate: (generation, chainBase64) => answer("installCertificate", { generation, chainBase64 }),
    deleteMtls: (generation) => answer("deleteMtls", { generation }),
    attest: (challenge) => answer("attest", { challenge }),
    passkeyRegister: (optionsJson) => answer("passkeyRegister", { optionsJson }),
    passkeyAuthenticate: (optionsJson) => answer("passkeyAuthenticate", { optionsJson }),
    resetConnections: () => answer("resetConnections", {}),
  };
  return { native, calls };
}

function body(b: any): string | Uint8Array | undefined {
  if (!b) return undefined;
  if ("text" in b) return b.text;
  if ("bytesBase64" in b) return new Uint8Array(Buffer.from(b.bytesBase64, "base64"));
  if ("zeroBytes" in b) return new Uint8Array(b.zeroBytes);
  throw new Error("unknown body form");
}

async function invoke(p: ReturnType<typeof createPossessio>, call: Record<string, any>) {
  switch (call.op) {
    case "fetch": {
      const r = await p.fetch(call.url, { ...call.init, body: body(call.init.body) });
      return { status: r.status, headers: r.headers.toObject(), bodyText: await r.text() };
    }
    case "startSession": return p.startSession();
    case "attest": return p.attest(call.challenge);
    case "passkeyAuthenticate": return p.passkey.authenticate(call.optionsJson);
    default: throw new Error(`op ${call.op}`);
  }
}

describe("bridge-cases.json", () => {
  test("error codes are the ones the layer knows", () => {
    expect([...spec.errorCodes].sort()).toEqual([...PossessioError.codes].sort());
  });

  for (const c of spec.cases as Case[]) {
    test(c.id, async () => {
      const { native, calls } = fakeNative(c);
      const p = createPossessio(c.moduleMissing ? null : native);
      let result: unknown;
      let error: PossessioError | undefined;
      try {
        result = await invoke(p, c.call);
      } catch (e) {
        error = e as PossessioError;
      }
      if (c.expectNative) expect(calls).toEqual([c.expectNative]);
      else expect(calls).toEqual([]);
      if (c.expect.error) {
        expect(error).toBeInstanceOf(PossessioError);
        expect(error!.code).toBe(c.expect.error.code);
        if (c.expect.error.host) expect(error!.host).toBe(c.expect.error.host);
      } else {
        if (error) throw error;
        expect(result).toEqual(c.expect.ok);
      }
    });
  }
});

describe("BK-B1 surface", () => {
  test("no API returns a key, a raw signature or a proof", () => {
    const p = createPossessio(null) as unknown as Record<string, unknown>;
    for (const name of Object.keys(p)) expect(name.toLowerCase()).not.toMatch(/sign|proof|privatekey|export/);
  });
});
