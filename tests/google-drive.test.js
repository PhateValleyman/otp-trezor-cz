import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { downloadEncryptedBackup, uploadEncryptedBackup } from "../src/google-drive.js";

globalThis.crypto ??= webcrypto;

const encrypted = JSON.stringify({
  version: 1,
  header: { slots: [{ type: 1 }] },
  db: "ciphertext",
});

function response(status, payload, headers = {}) {
  const text = typeof payload === "string" ? payload : JSON.stringify(payload);
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: (name) => headers[name.toLowerCase()] ?? null },
    json: async () => typeof payload === "string" ? JSON.parse(payload) : payload,
    text: async () => text,
  };
}

async function withMocks(fetchMock, callback, clientId = "unit-test.apps.googleusercontent.com") {
  const oldChrome = globalThis.chrome;
  const oldFetch = globalThis.fetch;
  globalThis.chrome = {
    runtime: { getManifest: () => ({ oauth2: { client_id: clientId } }) },
    identity: {
      getAuthToken: async ({ interactive }) => {
        assert.equal(interactive, true);
        return { token: "test-access-token" };
      },
      removeCachedAuthToken: async () => {},
    },
  };
  globalThis.fetch = fetchMock;
  try {
    await callback();
  } finally {
    if (oldChrome === undefined) delete globalThis.chrome;
    else globalThis.chrome = oldChrome;
    globalThis.fetch = oldFetch;
  }
}

test("blocks Drive OAuth while manifest client ID is still a placeholder", async () => {
  let called = false;
  await withMocks(async () => { called = true; }, async () => {
    await assert.rejects(() => downloadEncryptedBackup(), /chybí OAuth client ID/);
    assert.equal(called, false);
  }, "REPLACE_WITH_GOOGLE_OAUTH_CLIENT_ID.apps.googleusercontent.com");
});

test("refuses to upload plaintext Aegis backups", async () => {
  let called = false;
  await withMocks(async () => { called = true; }, async () => {
    await assert.rejects(() => uploadEncryptedBackup(JSON.stringify({ db: { entries: [] } })), /pouze heslem šifrovanou/);
    assert.equal(called, false);
  });
});

test("creates an encrypted backup only inside the Drive appDataFolder", async () => {
  const requests = [];
  await withMocks(async (url, init = {}) => {
    requests.push({ url: String(url), init });
    assert.equal(init.headers.Authorization, "Bearer test-access-token");
    if (String(url).includes("uploadType=multipart")) {
      assert.equal(init.method, "POST");
      assert.match(init.headers["Content-Type"], /multipart\/related/);
      assert.match(init.body, /"parents":\["appDataFolder"\]/);
      assert.match(init.body, /ciphertext/);
      return response(200, { id: "drive-file-1", modifiedTime: "2026-12-19T00:00:00Z" });
    }
    assert.match(String(url), /\/files\?/);
    return response(200, { files: [] });
  }, async () => {
    const result = await uploadEncryptedBackup(encrypted);
    assert.deepEqual(result, { id: "drive-file-1", modifiedTime: "2026-12-19T00:00:00Z", created: true });
  });
  assert.equal(requests.length, 2);
  const listUrl = new URL(requests[0].url);
  assert.equal(listUrl.searchParams.get("spaces"), "appDataFolder");
  assert.match(listUrl.searchParams.get("q"), /otp-trezor-vault\.aegis\.json/);
});

test("downloads and validates the encrypted Drive snapshot", async () => {
  let callCount = 0;
  await withMocks(async (url, init = {}) => {
    callCount += 1;
    assert.equal(init.headers.Authorization, "Bearer test-access-token");
    if (String(url).includes("/files?")) {
      return response(200, { files: [{ id: "drive-file-2", modifiedTime: "2026-12-19T00:01:00Z" }] });
    }
    assert.match(String(url), /drive-file-2\?alt=media/);
    return response(200, encrypted, { "content-length": String(encrypted.length) });
  }, async () => {
    const result = await downloadEncryptedBackup();
    assert.equal(result.content, encrypted);
    assert.equal(result.modifiedTime, "2026-12-19T00:01:00Z");
  });
  assert.equal(callCount, 2);
});
