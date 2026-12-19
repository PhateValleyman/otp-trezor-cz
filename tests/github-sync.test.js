import test from "node:test";
import assert from "node:assert/strict";
import {
  downloadEncryptedBackup,
  githubSyncConstants,
  uploadEncryptedBackup,
} from "../src/github-sync.js";

const encrypted = JSON.stringify({
  version: 1,
  header: {
    slots: [{
      type: 1,
      salt: "a".repeat(64),
      n: 32768,
      r: 8,
      p: 1,
      key: "b".repeat(64),
      key_params: { nonce: "c".repeat(24), tag: "d".repeat(32) },
    }],
    params: { nonce: "e".repeat(24), tag: "f".repeat(32) },
  },
  db: btoa("ciphertext"),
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

async function withFetch(mock, callback) {
  const previous = globalThis.fetch;
  globalThis.fetch = mock;
  try { await callback(); }
  finally { globalThis.fetch = previous; }
}

function decodeBase64Utf8(value) {
  return new TextDecoder().decode(Uint8Array.from(atob(value), (char) => char.charCodeAt(0)));
}

const repoMetadataUrl = `${githubSyncConstants.apiRoot}/repos/PhateValleyman/otp-trezor-vault`;
const contentUrl = `${repoMetadataUrl}/contents/${githubSyncConstants.backupPath}`;
const repoOptions = { owner: "PhateValleyman", repo: "otp-trezor-vault" };
const token = "github_pat_test_only_not_a_real_credential";

test("uses GitHub REST API without OAuth Device Flow endpoints", () => {
  assert.equal(githubSyncConstants.apiRoot, "https://api.github.com");
  assert.equal(githubSyncConstants.backupPath, "otp-trezor-vault.aegis.json");
  assert.equal("deviceCodeUrl" in githubSyncConstants, false);
  assert.equal("accessTokenUrl" in githubSyncConstants, false);
});

test("refuses encrypted backup upload without a PAT before contacting GitHub", async () => {
  let called = false;
  await withFetch(async () => { called = true; }, async () => {
    await assert.rejects(() => uploadEncryptedBackup(repoOptions.owner, repoOptions.repo, encrypted, ""), /fine-grained PAT/);
    assert.equal(called, false);
  });
});

test("refuses plaintext upload before contacting GitHub", async () => {
  let called = false;
  await withFetch(async () => { called = true; }, async () => {
    await assert.rejects(() => uploadEncryptedBackup(repoOptions.owner, repoOptions.repo, JSON.stringify({ db: { entries: [] } }), token), /pouze heslem šifrovanou/);
    assert.equal(called, false);
  });
});

test("rejects a forged password slot without full encrypted Aegis fields", async () => {
  let called = false;
  const malformed = JSON.stringify({ version: 1, header: { slots: [{ type: 1 }], params: {} }, db: btoa("plaintext") });
  await withFetch(async () => { called = true; }, async () => {
    await assert.rejects(() => uploadEncryptedBackup(repoOptions.owner, repoOptions.repo, malformed, token), /pouze heslem šifrovanou/);
    assert.equal(called, false);
  });
});

test("creates a backup only in a private repository and sends encrypted JSON with PAT Bearer auth", async () => {
  const requests = [];
  await withFetch(async (url, init = {}) => {
    requests.push({ url: String(url), init });
    assert.equal(init.headers.Authorization, `Bearer ${token}`);
    assert.equal(init.headers.Accept, "application/vnd.github+json");
    assert.equal(init.headers["X-GitHub-Api-Version"], githubSyncConstants.apiVersion);
    if (String(url) === repoMetadataUrl) return response(200, { private: true });
    if (String(url) === contentUrl && !init.method) return response(404, { message: "Not Found" });
    assert.equal(String(url), contentUrl);
    assert.equal(init.method, "PUT");
    const body = JSON.parse(init.body);
    assert.equal(body.sha, undefined);
    assert.equal(decodeBase64Utf8(body.content), encrypted);
    return response(201, { content: { path: githubSyncConstants.backupPath }, commit: { html_url: "https://github.com/PhateValleyman/otp-trezor-vault/commit/abc" } });
  }, async () => {
    const result = await uploadEncryptedBackup(repoOptions.owner, repoOptions.repo, encrypted, token);
    assert.deepEqual(result, {
      created: true,
      path: githubSyncConstants.backupPath,
      commitUrl: "https://github.com/PhateValleyman/otp-trezor-vault/commit/abc",
    });
  });
  assert.equal(requests.length, 3);
});

test("updates an existing backup using its current file SHA", async () => {
  await withFetch(async (url, init = {}) => {
    assert.equal(init.headers.Authorization, `Bearer ${token}`);
    if (String(url) === repoMetadataUrl) return response(200, { private: true });
    if (String(url) === contentUrl && !init.method) return response(200, { sha: "old-blob-sha", encoding: "base64", content: "" });
    assert.equal(String(url), contentUrl);
    const body = JSON.parse(init.body);
    assert.equal(body.sha, "old-blob-sha");
    assert.equal(decodeBase64Utf8(body.content), encrypted);
    return response(200, { content: { path: githubSyncConstants.backupPath }, commit: {} });
  }, async () => {
    const result = await uploadEncryptedBackup(repoOptions.owner, repoOptions.repo, encrypted, token);
    assert.equal(result.created, false);
  });
});

test("downloads and validates the encrypted backup using PAT Bearer auth", async () => {
  const encoded = btoa(String.fromCharCode(...new TextEncoder().encode(encrypted)));
  await withFetch(async (url, init = {}) => {
    assert.equal(init.headers.Authorization, `Bearer ${token}`);
    if (String(url) === repoMetadataUrl) return response(200, { private: true });
    assert.equal(String(url), contentUrl);
    return response(200, {
      path: githubSyncConstants.backupPath,
      size: new TextEncoder().encode(encrypted).length,
      encoding: "base64",
      content: encoded,
    });
  }, async () => {
    const result = await downloadEncryptedBackup(repoOptions.owner, repoOptions.repo, token);
    assert.deepEqual(result, { content: encrypted, path: githubSyncConstants.backupPath });
  });
});

test("does not store a backup in a public repository", async () => {
  await withFetch(async (url, init = {}) => {
    assert.equal(init.headers.Authorization, `Bearer ${token}`);
    assert.equal(String(url), repoMetadataUrl);
    return response(200, { private: false });
  }, async () => {
    await assert.rejects(() => uploadEncryptedBackup(repoOptions.owner, repoOptions.repo, encrypted, token), /musí být soukromý/);
  });
});

test("explains the required single-repository selection and contents permission on 403", async () => {
  await withFetch(async () => response(403, { message: "Resource not accessible by personal access token" }), async () => {
    await assert.rejects(() => downloadEncryptedBackup(repoOptions.owner, repoOptions.repo, token), /otp-trezor-vault.*Contents: Read and write/);
  });
});

test("reports invalid or expired PAT on 401", async () => {
  await withFetch(async () => response(401, { message: "Bad credentials" }), async () => {
    await assert.rejects(() => downloadEncryptedBackup(repoOptions.owner, repoOptions.repo, token), /PAT je neplatný, vypršel nebo byl odvolán/);
  });
});
