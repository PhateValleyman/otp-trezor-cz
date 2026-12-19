import test from "node:test";
import assert from "node:assert/strict";
import { accountsForProviderOrigin, normalizeProviderKey, normalizeProviderOrigin, sessionIsExpired } from "../src/autofill-shared.js";

test("provider origin accepts HTTPS and stores only the origin", () => {
  assert.equal(normalizeProviderOrigin("https://login.example.com/path?next=home"), "https://login.example.com");
  assert.equal(normalizeProviderOrigin("login.example.com"), "https://login.example.com");
  assert.throws(() => normalizeProviderOrigin("http://login.example.com"), /pouze pro HTTPS/);
  assert.throws(() => normalizeProviderOrigin("https://user:pass@login.example.com"), /pouze pro HTTPS/);
  assert.throws(() => normalizeProviderOrigin("https://login.example.com:8443"), /pouze pro HTTPS/);
});

test("provider key normalization is stable for case and surrounding whitespace", () => {
  assert.equal(normalizeProviderKey("  PŘÍKLAD  "), normalizeProviderKey("příklad"));
});

test("registered exact origin returns only its time-based provider accounts", () => {
  const tokens = [
    { id: "a", issuer: "Příklad", label: "Práce", type: "totp" },
    { id: "b", issuer: "Příklad", label: "Osobní", type: "steam" },
    { id: "c", issuer: "Příklad", label: "Záloha", type: "hotp" },
    { id: "d", issuer: "Jiný", label: "Účet", type: "totp" },
  ];
  const mappings = [
    { providerKey: "příklad", origin: "https://login.example.com" },
    { providerKey: "jiný", origin: "https://other.example.com" },
  ];
  assert.deepEqual(
    accountsForProviderOrigin(tokens, mappings, "https://login.example.com").map(({ id }) => id),
    ["a", "b"],
  );
  assert.deepEqual(
    accountsForProviderOrigin(tokens, mappings, "https://login.example.com").map(({ index }) => index),
    [0, 1],
  );
  assert.deepEqual(accountsForProviderOrigin(tokens, mappings, "https://not-registered.example.com"), []);
});

test("duplicate token IDs keep the provider-authorized session index", () => {
  const tokens = [
    { id: "collision", issuer: "Jiný", label: "Neautorizovaný", type: "totp" },
    { id: "collision", issuer: "Příklad", label: "Povolený účet", type: "totp" },
  ];
  const mapping = [{ providerKey: "příklad", origin: "https://login.example.com" }];
  const accounts = accountsForProviderOrigin(tokens, mapping, "https://login.example.com");
  assert.deepEqual(accounts.map(({ id, index }) => ({ id, index })), [{ id: "collision", index: 1 }]);
  assert.equal(tokens[accounts[0].index].issuer, "Příklad");
});

test("expired sessions do not enable autofill, while manual-lock-off sessions stay valid", () => {
  const session = { tokens: [{ id: "a" }], unlockedAt: 1000, lastActivityAt: 1000 };
  assert.equal(sessionIsExpired(session, { autoLockMinutes: 1 }, 60_001), false);
  assert.equal(sessionIsExpired(session, { autoLockMinutes: 1 }, 61_001), true);
  assert.equal(sessionIsExpired(session, { autoLockMinutes: 0 }, 10_000_000), false);
  assert.equal(sessionIsExpired({ tokens: [] }, { autoLockMinutes: 0 }), true);
});
