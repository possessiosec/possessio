// Copyright 2026 Under Protection
// SPDX-License-Identifier: Apache-2.0
import { type SessionKey, sessionKeyFrom } from "./dpop.ts";
import { PossessioError } from "./errors.ts";

/**
 * Where the key pair lives between page loads. IndexedDB keeps a non-extractable `CryptoKey`
 * as an opaque object (structured clone), so the private key is never serialized by the page.
 */
export interface KeyStorage {
  get(): Promise<CryptoKeyPair | null>;
  put(pair: CryptoKeyPair): Promise<void>;
  delete(): Promise<void>;
  /** Marker that a session was started, kept apart from the key to tell "never started" from "lost". */
  getStarted(): Promise<boolean>;
  setStarted(started: boolean): Promise<void>;
}

export class MemoryKeyStorage implements KeyStorage {
  private pair: CryptoKeyPair | null = null;
  private started = false;
  async get() { return this.pair; }
  async put(pair: CryptoKeyPair) { this.pair = pair; }
  async delete() { this.pair = null; }
  async getStarted() { return this.started; }
  async setStarted(v: boolean) { this.started = v; }
  /** Simulates the browser clearing storage: the key goes, the app still thinks it has a session. */
  clear() { this.pair = null; }
}

/** IndexedDB storage. One database per app; `name` separates several apps on one origin. */
export class IndexedDBKeyStorage implements KeyStorage {
  constructor(private readonly name = "possessio", private readonly idb: IDBFactory | undefined = globalThis.indexedDB) {}

  private open(): Promise<IDBDatabase> {
    const idb = this.idb;
    if (!idb) return Promise.reject(new PossessioError("unsupported", "IndexedDB unavailable"));
    return new Promise((resolve, reject) => {
      const req = idb.open(this.name, 1);
      req.onupgradeneeded = () => req.result.createObjectStore("keys");
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(new PossessioError("unsupported", "IndexedDB open failed"));
    });
  }

  private async tx<T>(mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
    const db = await this.open();
    try {
      return await new Promise<T>((resolve, reject) => {
        const req = fn(db.transaction("keys", mode).objectStore("keys"));
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(new PossessioError("unsupported", "IndexedDB request failed"));
      });
    } finally {
      db.close();
    }
  }

  async get() { return ((await this.tx("readonly", (s) => s.get("session"))) as CryptoKeyPair | undefined) ?? null; }
  async put(pair: CryptoKeyPair) { await this.tx("readwrite", (s) => s.put(pair, "session")); }
  async delete() { await this.tx("readwrite", (s) => s.delete("session")); }
  async getStarted() { return (await this.tx("readonly", (s) => s.get("started"))) === true; }
  async setStarted(v: boolean) { await this.tx("readwrite", (s) => s.put(v, "started")); }
}

export type SessionInfo = { jkt: string; protection: "browser" };

/** The DPoP key of one login session (BK-B20, BK-B25). */
export class WebSession {
  private readonly storage: KeyStorage;
  private cached: SessionKey | null = null;

  constructor(opts: { storage?: KeyStorage } = {}) {
    this.storage = opts.storage ?? new IndexedDBKeyStorage();
  }

  /** New key for a new login; the previous one is deleted (BK-K4). Use `jkt` as `dpop_jkt` (BK-W1). */
  async startSession(): Promise<SessionInfo> {
    await this.endSession();
    const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"])) as CryptoKeyPair;
    if (pair.privateKey.extractable) throw new PossessioError("unsupported", "browser returned an extractable key");
    await this.storage.put(pair);
    await this.storage.setStarted(true);
    this.cached = await sessionKeyFrom(pair);
    return { jkt: this.cached.jkt, protection: "browser" };
  }

  async endSession(): Promise<void> {
    this.cached = null;
    await this.storage.delete();
    await this.storage.setStarted(false);
  }

  /** Current key, or `null` when no session was started. */
  async current(): Promise<SessionKey | null> {
    const pair = await this.storage.get();
    if (!pair) {
      this.cached = null;
      return null;
    }
    if (!this.cached) this.cached = await sessionKeyFrom(pair);
    return this.cached;
  }

  /** Like `current`, but a started session whose key is gone is `keyLost`: log in again (ST-108). */
  async requireCurrent(): Promise<SessionKey> {
    const key = await this.current();
    if (key) return key;
    throw new PossessioError((await this.storage.getStarted()) ? "keyLost" : "noSession");
  }
}
