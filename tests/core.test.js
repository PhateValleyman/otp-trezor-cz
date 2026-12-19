import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import scryptModule from "scrypt-js";
import { decryptLocalSecret, encryptLocalSecret, generateToken, importBackup, normalizeOtpEntry, secondsRemaining, toAegisEncryptedBackup, toAegisPlainBackup, toCotpBackup, toCotpOtpUriBackup, toOtpAuthUri } from "../src/core.js";
import QRCode from "qrcode-generator";

globalThis.crypto ??= webcrypto;
const { scrypt } = scryptModule;
const encoder = new TextEncoder();

function bytesToHex(bytes) {
  return [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}
function toBase32(bytes) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0;
  let buffer = 0;
  let result = "";
  for (const byte of bytes) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      result += alphabet[(buffer >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits) result += alphabet[(buffer << (5 - bits)) & 31];
  return result;
}

async function encryptAegisFixture(clearDb, password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const wrapNonce = crypto.getRandomValues(new Uint8Array(12));
  const dbNonce = crypto.getRandomValues(new Uint8Array(12));
  const master = crypto.getRandomValues(new Uint8Array(32));
  const n = 1024;
  const r = 8;
  const p = 1;
  const derived = await scrypt(encoder.encode(password), salt, n, r, p, 32);
  const wrappingKey = await crypto.subtle.importKey("raw", derived, { name: "AES-GCM" }, false, ["encrypt"]);
  const wrapped = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: wrapNonce }, wrappingKey, master));
  const dbKey = await crypto.subtle.importKey("raw", master, { name: "AES-GCM" }, false, ["encrypt"]);
  const encryptedDb = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: dbNonce }, dbKey, encoder.encode(JSON.stringify(clearDb))));
  const asBase64 = (data) => Buffer.from(data).toString("base64");
  return {
    version: 1,
    header: {
      slots: [{
        type: 1,
        uuid: crypto.randomUUID(),
        key: bytesToHex(wrapped.slice(0, -16)),
        key_params: { nonce: bytesToHex(wrapNonce), tag: bytesToHex(wrapped.slice(-16)) },
        n, r, p, salt: bytesToHex(salt),
      }],
      params: { nonce: bytesToHex(dbNonce), tag: bytesToHex(encryptedDb.slice(-16)) },
    },
    db: asBase64(encryptedDb.slice(0, -16)),
  };
}

const plainDb = {
  version: 3,
  entries: [{
    type: "totp", uuid: "fixture-1", name: "test účet", issuer: "Příklad",
    info: { secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", algo: "SHA1", digits: 6, period: 30 },
  }],
};

test("imports a plain Aegis JSON backup", async () => {
  const result = await importBackup(JSON.stringify({ version: 1, header: { slots: null, params: null }, db: plainDb }));
  assert.equal(result.source, "Aegis");
  assert.equal(result.tokens.length, 1);
  assert.equal(result.tokens[0].issuer, "Příklad");
  assert.equal(result.tokens[0].label, "test účet");
});

test("decrypts an encrypted Aegis JSON backup and rejects a wrong password", async () => {
  const backup = await encryptAegisFixture(plainDb, "spravne-heslo");
  const result = await importBackup(JSON.stringify(backup), "spravne-heslo");
  assert.equal(result.tokens.length, 1);
  await assert.rejects(() => importBackup(JSON.stringify(backup), "spatne-heslo"), /Heslo je nesprávné/);
});

test("imports and exports embedded provider icons while recalculating their hash", async () => {
  const entry = {
    ...plainDb.entries[0],
    icon: "aWNvbg==",
    icon_mime: "image/jpeg",
    icon_hash: "0".repeat(64),
  };
  const imported = await importBackup(JSON.stringify({ db: { ...plainDb, entries: [entry] } }));
  assert.equal(imported.tokens[0].icon.dataBase64, "aWNvbg==");
  assert.equal(imported.tokens[0].icon.mimeType, "image/jpeg");
  assert.notEqual(imported.tokens[0].icon.hash, "0".repeat(64));
  const exported = toAegisPlainBackup(imported.tokens).db.entries[0];
  assert.equal(exported.icon, "aWNvbg==");
  assert.equal(exported.icon_mime, "image/jpeg");
  assert.equal(exported.icon_hash, imported.tokens[0].icon.hash);
});

test("removes exact duplicates but keeps different labels and HOTP counters", async () => {
  const base = {
    issuer: "Příklad", label: "admin", secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
    digits: 6, algorithm: "SHA1", period: 30, counter: 0, pin: null,
  };
  const cotp = { elements: [
    { ...base, type: "TOTP" },
    { ...base, issuer: "pŘÍKLAD", secret: `${base.secret.slice(0, 16)} ${base.secret.slice(16)}`, type: "TOTP" },
    { ...base, label: "root", type: "TOTP" },
    { ...base, type: "HOTP", counter: 4 },
    { ...base, type: "HOTP", counter: 4 },
    { ...base, type: "HOTP", counter: 5 },
  ] };
  const result = await importBackup(JSON.stringify(cotp));
  assert.equal(result.duplicates, 2);
  assert.equal(result.tokens.length, 4);
  assert.ok(result.tokens.some((token) => token.label === "root"));
  assert.deepEqual(result.tokens.filter((token) => token.type === "hotp").map((token) => token.counter).sort(), [4, 5]);
});

test("creates a password-encrypted Aegis backup that decrypts again", async () => {
  const token = normalizeOtpEntry({
    id: "secret-fixture", issuer: "Příklad", label: "admin", type: "totp",
    secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", algorithm: "SHA1", digits: 6, period: 30,
  });
  const encrypted = await toAegisEncryptedBackup([token], "dlouhe-testovaci-heslo");
  assert.equal(encrypted.header.slots[0].n, 32768);
  assert.equal(encrypted.header.slots[0].r, 8);
  assert.equal(encrypted.header.slots[0].p, 1);
  assert.match(encrypted.header.slots[0].uuid, /^[0-9a-f-]{36}$/i);
  assert.equal(typeof encrypted.db, "string");
  assert.ok(!encrypted.db.includes(token.secret));
  const restored = await importBackup(JSON.stringify(encrypted), "dlouhe-testovaci-heslo");
  assert.equal(restored.tokens[0].secret, token.secret);
  await assert.rejects(() => importBackup(JSON.stringify(encrypted), "spatne-heslo"), /Heslo je nesprávné/);
});

test("encrypts a GitHub PAT at rest with the vault passphrase and authenticates it on decrypt", async () => {
  const token = "github_pat_test_only_not_a_real_credential_1234567890";
  const first = await encryptLocalSecret(token, "dlouhe-testovaci-heslo");
  const second = await encryptLocalSecret(token, "dlouhe-testovaci-heslo");
  assert.equal(first.version, 1);
  assert.equal(first.kdf, "scrypt");
  assert.deepEqual([first.n, first.r, first.p], [32768, 8, 1]);
  assert.notEqual(first.salt, second.salt);
  assert.notEqual(first.nonce, second.nonce);
  assert.ok(!JSON.stringify(first).includes(token));
  assert.equal(await decryptLocalSecret(first, "dlouhe-testovaci-heslo"), token);
  await assert.rejects(() => decryptLocalSecret(first, "spatne-heslo"), /Heslo trezoru je nesprávné/);
  const altered = { ...first, ciphertext: `${first.ciphertext[0] === "A" ? "B" : "A"}${first.ciphertext.slice(1)}` };
  await assert.rejects(() => decryptLocalSecret(altered, "dlouhe-testovaci-heslo"), /nelze ověřit/);
  await assert.rejects(() => decryptLocalSecret({ ...first, n: 2 ** 31 }, "dlouhe-testovaci-heslo"), /poškozený/);
});

test("imports cotp database JSON and cotp OTP-URI exports", async () => {
  const cotp = { version: 2, elements: [{
    secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", issuer: "Server", label: "admin",
    digits: 6, type: "TOTP", algorithm: "SHA1", period: 30, counter: null, pin: null,
  }] };
  const imported = await importBackup(JSON.stringify(cotp));
  assert.equal(imported.source, "cotp");
  assert.equal(imported.tokens[0].label, "admin");
  const uri = "otpauth://totp/Server:admin?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=6&period=30";
  const fromUri = await importBackup(JSON.stringify({ items: [uri] }));
  assert.equal(fromUri.source, "cotp / otpauth");
  assert.equal(fromUri.tokens[0].issuer, "Server");
});

test("validates edited tokens and round-trips all supported export formats", async () => {
  const edited = normalizeOtpEntry({
    id: "edited-id", issuer: "Příklad", label: "admin", type: "hotp",
    secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", algorithm: "SHA1",
    digits: 6, period: 30, counter: 12,
  });
  assert.equal(edited.id, "edited-id");
  assert.equal(edited.counter, 12);
  assert.throws(() => normalizeOtpEntry({ ...edited, secret: "not-secret0" }), /platný formát Base32/);

  for (const [format, expectedSource] of [
    [toAegisPlainBackup([edited]), "Aegis"],
    [toCotpBackup([edited]), "cotp"],
    [toCotpOtpUriBackup([edited]), "cotp \/ otpauth"],
  ]) {
    const restored = await importBackup(JSON.stringify(format));
    assert.equal(restored.source, expectedSource);
    assert.equal(restored.tokens[0].issuer, "Příklad");
    assert.equal(restored.tokens[0].type, "hotp");
    assert.equal(restored.tokens[0].counter, 12);
  }

  const uri = toOtpAuthUri(edited);
  const qr = QRCode(0, "M");
  qr.addData(uri, "Byte");
  qr.make();
  assert.ok(qr.getModuleCount() >= 21);
  assert.equal(typeof qr.isDark(0, 0), "boolean");
});

test("matches RFC 4226 HOTP counter zero", async () => {
  const token = { type: "hotp", secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", algorithm: "SHA1", digits: 6, period: 30, counter: 0 };
  assert.equal(await generateToken(token, 0), "755224");
});

test("matches RFC 6238 TOTP vectors for SHA-1, SHA-256 and SHA-512", async () => {
  const secret = encoder.encode("12345678901234567890");
  const vectors = [
    ["SHA1", secret, "94287082"],
    ["SHA256", encoder.encode("12345678901234567890123456789012"), "46119246"],
    ["SHA512", encoder.encode("1234567890123456789012345678901234567890123456789012345678901234"), "90693936"],
  ];
  for (const [algorithm, key, expected] of vectors) {
    const token = { type: "totp", secret: toBase32(key), algorithm, digits: 8, period: 30 };
    assert.equal(await generateToken(token, 59_000), expected, algorithm);
  }
});

test("supports Steam, Yandex and mOTP variants exported by cotp", async () => {
  const steam = { type: "steam", secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", algorithm: "SHA1", digits: 5, period: 30 };
  assert.match(await generateToken(steam, 59_000), /^[23456789BCDFGHJKMNPQRTVWXY]{5}$/);

  const yandex = {
    type: "yandex", secret: "6SB2IKNM6OBZPAVBVTOHDKS4FAAAAAAADFUTQMBTRY",
    algorithm: "SHA256", digits: 8, period: 30, pin: "5239",
  };
  assert.equal(await generateToken(yandex, 1_641_559_648_000), "UMOZDICQ");

  const motp = { type: "motp", secret: "e3152afee62599c8", algorithm: "MD5", digits: 6, period: 10, pin: "1234" };
  assert.equal(await generateToken(motp, 165_892_298_000), "e7d8b6");
});

test("reports the remaining TOTP time and no timer for HOTP", () => {
  assert.equal(secondsRemaining({ type: "totp", period: 30 }, 59_000), 1);
  assert.equal(secondsRemaining({ type: "hotp" }, 59_000), null);
});
