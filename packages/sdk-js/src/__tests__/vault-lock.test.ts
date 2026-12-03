import { webcrypto } from "node:crypto";
import { IDBFactory } from "fake-indexeddb";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { PasskeyClient, Vault } from "../index.js";

const prfOutput = new Uint8Array(32).fill(42).buffer;
const mockFetch = vi.fn();

async function authenticate(client: PasskeyClient, output: ArrayBuffer | null = prfOutput) {
  mockFetch
    .mockResolvedValueOnce({ ok: true, json: async () => ({ challenge: "AQ", rpId: "example.com" }) })
    .mockResolvedValueOnce({ ok: true, json: async () => ({ authenticated: true, userId: "alice" }) });
  vi.stubGlobal("navigator", { credentials: { get: async () => ({
    id: "credential", rawId: new ArrayBuffer(1), type: "public-key",
    response: { clientDataJSON: new ArrayBuffer(1), authenticatorData: new ArrayBuffer(1), signature: new ArrayBuffer(1) },
    getClientExtensionResults: () => output ? { prf: { results: { first: output } } } : {},
  }) } });
  await client.authenticate("alice");
}

async function seedLegacyCache() {
  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const hmac = await crypto.subtle.generateKey({ name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const db = await new Promise<IDBDatabase>((resolve, reject) => {
    const request = indexedDB.open("open-passkey", 1);
    request.onupgradeneeded = () => request.result.createObjectStore("vault-keys");
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction("vault-keys", "readwrite");
    tx.objectStore("vault-keys").put(key, "encryption-key");
    tx.objectStore("vault-keys").put(hmac, "hmac-key");
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error);
  });
  return db;
}

describe("vault fresh-PRF policy", () => {
  beforeEach(() => {
    vi.stubGlobal("crypto", webcrypto);
    vi.stubGlobal("indexedDB", new IDBFactory());
    vi.stubGlobal("fetch", mockFetch);
    mockFetch.mockReset();
  });

  it("refuses remembered unlock and erases a previously issued browser cache", async () => {
    const db = await seedLegacyCache();
    // A valid server session does not authorize releasing a decryption key.
    expect(await Vault.restore("https://example.com/passkey", "valid-session")).toBeNull();
    const count = await new Promise<number>((resolve) => {
      const request = db.transaction("vault-keys").objectStore("vault-keys").count();
      request.onsuccess = () => resolve(request.result);
    });
    expect(count).toBe(0);
    db.close();
  });

  it("refuses creation of new remembered unlock caches", async () => {
    const vault = new Vault(prfOutput, "https://example.com/passkey");
    await expect(vault.persistKey()).rejects.toThrow("fresh PRF");
    expect(await Vault.restore("https://example.com/passkey")).toBeNull();
  });

  it("revokes old vault references on lock and requires a new PRF ceremony", async () => {
    const client = new PasskeyClient({ baseUrl: "https://example.com/passkey" });
    await authenticate(client);
    const vault = client.vault();
    mockFetch.mockResolvedValue({ ok: true, status: 204 });
    await vault.setItem("secret", "before lock");
    await client.lock();
    mockFetch.mockClear();
    expect(() => client.vault()).toThrow("PRF");
    await expect(vault.getItem("secret")).rejects.toThrow("locked");
    await expect(vault.setItem("secret", "after lock")).rejects.toThrow("locked");
    await expect(vault.removeItem("secret")).rejects.toThrow("locked");
    expect(mockFetch).not.toHaveBeenCalled();
    await authenticate(client);
    const fresh = client.vault();
    mockFetch.mockResolvedValue({ ok: true, status: 204 });
    await fresh.setItem("secret", "after fresh PRF");
    await expect(vault.setItem("secret", "still locked")).rejects.toThrow("locked");
  });

  it("locks locally even when server logout fails", async () => {
    const client = new PasskeyClient({ baseUrl: "https://example.com/passkey" });
    await authenticate(client);
    const vault = client.vault();
    mockFetch.mockRejectedValue(new Error("offline"));
    await expect(client.logout()).rejects.toThrow("offline");
    expect(() => client.vault()).toThrow("PRF");
    await expect(vault.getItem("secret")).rejects.toThrow("locked");
  });

  it("does not carry a previous credential's PRF into a login without PRF", async () => {
    const client = new PasskeyClient({ baseUrl: "https://example.com/passkey" });
    await authenticate(client);
    const previous = client.vault();
    await authenticate(client, null);
    expect(() => client.vault()).toThrow("PRF");
    await expect(previous.getItem("secret")).rejects.toThrow("locked");
  });

  it("does not finish an in-flight decryption after lock", async () => {
    const client = new PasskeyClient({ baseUrl: "https://example.com/passkey" });
    await authenticate(client);
    const vault = client.vault();
    const writes: string[] = [];
    mockFetch.mockImplementationOnce(async (_url, init) => {
      writes.push(JSON.parse(init.body).value);
      return { ok: true, status: 204 };
    });
    await vault.setItem("secret", "plaintext");
    let release: (value: unknown) => void;
    mockFetch.mockImplementationOnce(() => new Promise((resolve) => { release = resolve; }));
    const pending = vault.getItem("secret");
    await vi.waitFor(() => expect(release!).toBeTypeOf("function"));
    await client.lock();
    release!({ ok: true, status: 200, json: async () => ({ value: writes[0] }) });
    await expect(pending).rejects.toThrow("locked");
  });

  it("does not let an authentication already in progress unlock after lock", async () => {
    const client = new PasskeyClient({ baseUrl: "https://example.com/passkey" });
    let finish: (value: unknown) => void;
    mockFetch
      .mockResolvedValueOnce({ ok: true, json: async () => ({ challenge: "AQ", rpId: "example.com" }) })
      .mockImplementationOnce(() => new Promise((resolve) => { finish = resolve; }));
    vi.stubGlobal("navigator", { credentials: { get: async () => ({
      id: "credential", rawId: new ArrayBuffer(1), type: "public-key",
      response: { clientDataJSON: new ArrayBuffer(1), authenticatorData: new ArrayBuffer(1), signature: new ArrayBuffer(1) },
      getClientExtensionResults: () => ({ prf: { results: { first: prfOutput } } }),
    }) } });
    const pending = client.authenticate("alice");
    await vi.waitFor(() => expect(finish!).toBeTypeOf("function"));
    await client.lock();
    finish!({ ok: true, json: async () => ({ authenticated: true, userId: "alice" }) });
    await expect(pending).rejects.toThrow("locked during authentication");
    expect(() => client.vault()).toThrow("PRF");
  });

  it("refuses restore even when browser storage is unavailable", async () => {
    vi.stubGlobal("indexedDB", undefined);
    expect(await Vault.restore("https://example.com/passkey", "valid-session")).toBeNull();
    await expect(new Vault(prfOutput, "https://example.com/passkey").persistKey()).rejects.toThrow("fresh PRF");
  });
});
