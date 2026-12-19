import scryptModule from "scrypt-js";
import md5 from "js-md5";

const { scrypt } = scryptModule;

const SUPPORTED_TYPES = new Set(["totp", "hotp", "steam", "yandex", "motp"]);
const SUPPORTED_ALGORITHMS = new Set(["SHA1", "SHA256", "SHA512", "MD5"]);
const STEAM_ALPHABET = "23456789BCDFGHJKMNPQRTVWXY";
const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const encoder = new TextEncoder();
const MAX_ICON_BASE64_LENGTH = 512 * 1024;
const MAX_TOTAL_ICON_BASE64_LENGTH = 4 * 1024 * 1024;

export function decodeBase32(value) {
  const text = String(value ?? "").toUpperCase().replace(/[\s=-]/g, "");
  if (!text || /[^A-Z2-7]/.test(text)) throw new Error("Tajný klíč nemá platný formát Base32.");
  let bits = 0;
  let buffer = 0;
  const out = [];
  for (const char of text) {
    buffer = (buffer << 5) | BASE32_ALPHABET.indexOf(char);
    bits += 5;
    if (bits >= 8) {
      out.push((buffer >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

function decodeHex(value, field = "hex") {
  const text = String(value ?? "").trim();
  if (!text || text.length % 2 || !/^[0-9a-f]+$/i.test(text)) {
    throw new Error(`Neplatná hodnota ${field} v záloze.`);
  }
  return Uint8Array.from(text.match(/.{2}/g), (pair) => Number.parseInt(pair, 16));
}

function decodeBase64(value) {
  const binary = atob(String(value));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

function encodeBase64(bytes) {
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
  }
  return btoa(binary);
}

function bytesToHex(bytes) {
  return [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function concatBytes(...parts) {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const result = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

function getCrypto() {
  if (!globalThis.crypto?.subtle) throw new Error("Tento prohlížeč nepodporuje potřebné místní kryptografické funkce.");
  return globalThis.crypto.subtle;
}

async function aesGcmDecrypt(rawKey, nonceHex, tagHex, ciphertext) {
  const subtle = getCrypto();
  const key = await subtle.importKey("raw", rawKey, { name: "AES-GCM" }, false, ["decrypt"]);
  const payload = concatBytes(ciphertext, decodeHex(tagHex, "ověřovací značky"));
  return new Uint8Array(await subtle.decrypt(
    { name: "AES-GCM", iv: decodeHex(nonceHex, "nonce"), tagLength: 128 },
    key,
    payload,
  ));
}

function validateScryptParams(slot) {
  const n = Number(slot.n);
  const r = Number(slot.r);
  const p = Number(slot.p);
  if (!Number.isSafeInteger(n) || n < 2 || (n & (n - 1)) !== 0 ||
      !Number.isSafeInteger(r) || r < 1 || r > 16 ||
      !Number.isSafeInteger(p) || p < 1 || p > 4 ||
      128 * n * r > 128 * 1024 * 1024) {
    throw new Error("Parametry šifrování zálohy nejsou podporované nebo jsou příliš náročné.");
  }
  return { n, r, p };
}

function normalizeIcon(source) {
  const value = source.icon;
  if (!value) return null;
  let dataBase64 = typeof value === "object" ? String(value.dataBase64 ?? "") : String(value);
  let mimeType = String((typeof value === "object" ? value.mimeType : source.icon_mime) ?? "image/jpeg").toLowerCase();
  const hash = typeof value === "object" ? value.hash : source.icon_hash;
  if (mimeType === "image/jpg") mimeType = "image/jpeg";
  if (dataBase64.startsWith("data:")) {
    const match = dataBase64.match(/^data:image\/jpeg;base64,([A-Za-z0-9+/=]+)$/i);
    if (!match) return null;
    mimeType = "image/jpeg";
    dataBase64 = match[1];
  }
  dataBase64 = dataBase64.replace(/\s/g, "");
  if (mimeType !== "image/jpeg" ||
      !dataBase64 ||
      dataBase64.length > MAX_ICON_BASE64_LENGTH ||
      !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(dataBase64)) return null;
  return {
    dataBase64,
    mimeType,
    hash: typeof hash === "string" && /^[a-f0-9]{64}$/i.test(hash) ? hash.toLowerCase() : null,
  };
}

async function decryptAegis(backup, password) {
  if (!password) throw new Error("Záloha je šifrovaná. Zadejte její heslo.");
  const slots = backup.header?.slots?.filter((slot) => Number(slot.type) === 1) ?? [];
  if (!slots.length) throw new Error("Záloha nemá podporovaný heslový klíč Aegis.");

  let masterKey = null;
  for (const slot of slots) {
    let derived;
    try {
      const { n, r, p } = validateScryptParams(slot);
      const salt = decodeHex(slot.salt, "soli");
      derived = await scrypt(encoder.encode(password), salt, n, r, p, 32);
      masterKey = await aesGcmDecrypt(
        derived,
        slot.key_params?.nonce,
        slot.key_params?.tag,
        decodeHex(slot.key, "klíče"),
      );
      break;
    } catch (error) {
      if (error?.message?.includes("příliš náročné") || error?.message?.includes("nejsou podporované")) throw error;
    } finally {
      derived?.fill(0);
    }
  }
  if (!masterKey) throw new Error("Heslo je nesprávné nebo záloha není platná.");

  try {
    if (typeof backup.db !== "string" || !backup.header?.params) throw new Error("Šifrovaná záloha Aegis je neúplná.");
    const clear = await aesGcmDecrypt(
      masterKey,
      backup.header.params.nonce,
      backup.header.params.tag,
      decodeBase64(backup.db),
    );
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(clear));
  } catch (error) {
    if (error instanceof SyntaxError) throw new Error("Rozšifrovaná záloha Aegis neobsahuje platná data.");
    throw error;
  } finally {
    masterKey.fill(0);
  }
}

function normalizeEntry(source, origin = "aegis") {
  const info = origin === "aegis" ? (source.info ?? {}) : source;
  const type = String(source.type ?? info.type ?? "totp").toLowerCase();
  if (!SUPPORTED_TYPES.has(type)) throw new Error(`nepodporovaný typ OTP „${type}“`);
  const algorithm = String(info.algo ?? info.algorithm ?? source.algorithm ?? "SHA1").toUpperCase().replace("-", "");
  if (!SUPPORTED_ALGORITHMS.has(algorithm)) throw new Error(`nepodporovaný algoritmus „${algorithm}“`);
  const secret = String(info.secret ?? source.secret ?? "").trim();
  if (!secret) throw new Error("chybí tajný klíč");
  if (type === "motp") {
    if (!/^(?:[0-9a-f]{2})+$/i.test(secret)) throw new Error("mOTP vyžaduje hexadecimální tajný klíč");
  } else {
    decodeBase32(secret);
  }
  const digits = Number(info.digits ?? source.digits ?? (type === "steam" ? 5 : 6));
  const period = Number(info.period ?? source.period ?? 30);
  const counter = Number(info.counter ?? source.counter ?? 0);
  if (!Number.isSafeInteger(digits) || digits < 1 || digits > 10) throw new Error("počet číslic musí být 1–10");
  if (!Number.isSafeInteger(period) || period < 1 || period > 86400) throw new Error("časový interval je neplatný");
  if (!Number.isSafeInteger(counter) || counter < 0) throw new Error("čítač HOTP je neplatný");
  if ((type === "motp" || type === "yandex") && !String(info.pin ?? source.pin ?? "")) {
    throw new Error(`${type.toUpperCase()} vyžaduje PIN`);
  }
  return {
    id: String(source.uuid ?? source.id ?? crypto.randomUUID()),
    issuer: String(source.issuer ?? "").trim(),
    label: String(source.name ?? source.label ?? "").trim(),
    type,
    secret,
    algorithm,
    digits,
    period: type === "steam" ? 30 : period,
    counter,
    pin: String(info.pin ?? source.pin ?? ""),
    icon: normalizeIcon(source),
  };
}

export function normalizeOtpEntry(source) {
  return normalizeEntry(source, "cotp");
}

function parseOtpUri(text) {
  let url;
  try { url = new URL(text); } catch { throw new Error("Neplatná otpauth adresa."); }
  if (url.protocol !== "otpauth:") throw new Error("Očekává se adresa otpauth://.");
  const type = url.hostname.toLowerCase();
  const rawLabel = decodeURIComponent(url.pathname.replace(/^\//, ""));
  const params = url.searchParams;
  let issuer = params.get("issuer") ?? "";
  let label = rawLabel;
  const colon = rawLabel.indexOf(":");
  if (!issuer && colon >= 0) issuer = rawLabel.slice(0, colon).trim();
  if (colon >= 0) label = rawLabel.slice(colon + 1).trim();
  return normalizeEntry({
    type,
    issuer,
    label,
    secret: params.get("secret"),
    algorithm: params.get("algorithm") ?? "SHA1",
    digits: params.get("digits") ?? (type === "steam" ? "5" : "6"),
    period: params.get("period") ?? "30",
    counter: params.get("counter") ?? "0",
    pin: params.get("pin") ?? "",
  }, "cotp");
}

function duplicateSignature(token) {
  const normalizeText = (value) => String(value ?? "").normalize("NFKC").trim().toLocaleLowerCase("cs");
  const secret = token.type === "motp"
    ? String(token.secret).toLowerCase().replace(/[\s-]/g, "")
    : String(token.secret).toUpperCase().replace(/[\s=-]/g, "");
  return JSON.stringify([
    normalizeText(token.issuer),
    normalizeText(token.label),
    token.type,
    secret,
    token.algorithm,
    token.digits,
    token.type === "hotp" ? null : token.period,
    token.type === "hotp" ? token.counter : null,
    token.pin || "",
  ]);
}

export function areDuplicateEntries(first, second) {
  return duplicateSignature(first) === duplicateSignature(second);
}

function uniqueEntries(tokens) {
  const seen = new Set();
  const unique = [];
  let duplicates = 0;
  for (const token of tokens) {
    const signature = duplicateSignature(token);
    if (seen.has(signature)) {
      duplicates += 1;
      continue;
    }
    seen.add(signature);
    unique.push(token);
  }
  return { tokens: unique, duplicates };
}

async function prepareImportedIcons(tokens) {
  let usedLength = 0;
  let omitted = 0;
  for (const token of tokens) {
    if (!token.icon) continue;
    if (usedLength + token.icon.dataBase64.length > MAX_TOTAL_ICON_BASE64_LENGTH) {
      token.icon = null;
      omitted += 1;
      continue;
    }
    usedLength += token.icon.dataBase64.length;
    try {
      const digest = await getCrypto().digest("SHA-256", decodeBase64(token.icon.dataBase64));
      token.icon.hash = bytesToHex(new Uint8Array(digest));
    } catch {
      token.icon = null;
      omitted += 1;
    }
  }
  return omitted;
}

export async function importBackup(text, password = "") {
  let input;
  try { input = JSON.parse(text); } catch { throw new Error("Soubor není platný JSON."); }
  let entries;
  let skipped = 0;
  let source = "Aegis";

  if (input && Object.hasOwn(input, "db")) {
    const db = typeof input.db === "string" ? await decryptAegis(input, password) : input.db;
    entries = Array.isArray(db?.entries) ? db.entries : [];
    source = "Aegis";
  } else if (input && Array.isArray(input.elements)) {
    entries = input.elements;
    source = "cotp";
  } else if (input && Array.isArray(input.items)) {
    entries = [];
    for (const uri of input.items) {
      try { entries.push(parseOtpUri(String(uri))); } catch { skipped += 1; }
    }
    source = "cotp / otpauth";
  } else {
    throw new Error("Formát nerozpoznán. Vyberte zálohu Aegis nebo cotp JSON.");
  }

  const tokens = [];
  for (const entry of entries) {
    try {
      tokens.push(source === "cotp / otpauth" ? entry : normalizeEntry(entry, source === "Aegis" ? "aegis" : "cotp"));
    }
    catch { skipped += 1; }
  }
  if (!tokens.length) throw new Error(source === "cotp / otpauth"
    ? "V seznamu otpauth nebyl nalezen žádný podporovaný účet."
    : "Záloha neobsahuje žádný podporovaný účet OTP.");
  const result = uniqueEntries(tokens);
  const iconsOmitted = await prepareImportedIcons(result.tokens);
  return { tokens: sortEntries(result.tokens), source, skipped, duplicates: result.duplicates, iconsOmitted };
}

function sortEntries(entries) {
  return entries.sort((a, b) => `${a.issuer} ${a.label}`.localeCompare(`${b.issuer} ${b.label}`, "cs"));
}

function counterBytes(counter) {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(counter), false);
  return out;
}

async function hmac(keyBytes, message, algorithm) {
  if (algorithm === "MD5") return new Uint8Array(md5.hmac.arrayBuffer(keyBytes, message));
  const hash = algorithm === "SHA256" ? "SHA-256" : algorithm === "SHA512" ? "SHA-512" : "SHA-1";
  const key = await getCrypto().importKey("raw", keyBytes, { name: "HMAC", hash }, false, ["sign"]);
  return new Uint8Array(await getCrypto().sign("HMAC", key, message));
}

function truncate31(digest) {
  const offset = digest[digest.length - 1] & 0x0f;
  if (offset + 4 > digest.length) throw new Error("OTP digest je neplatný.");
  return (((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff)) >>> 0;
}

function truncate64(digest) {
  const offset = digest[digest.length - 1] & 0x0f;
  if (offset + 8 > digest.length) throw new Error("Yandex OTP digest je příliš krátký pro dynamické zkrácení.");
  let value = 0n;
  for (let i = 0; i < 8; i += 1) value = (value << 8n) | BigInt(digest[offset + i] & (i === 0 ? 0x7f : 0xff));
  return value;
}

function decimalCode(number, digits) {
  return (number % (10 ** digits)).toString().padStart(digits, "0");
}

async function generateTokenAt(token, timestampMs) {
  if (token.type === "motp") {
    const step = Math.floor(timestampMs / 1000 / token.period);
    const digest = md5(`${step}${token.secret.toLowerCase()}${token.pin}`);
    return digest.slice(0, token.digits);
  }

  const secret = decodeBase32(token.secret);
  const step = Math.floor(timestampMs / 1000 / (token.period || 30));
  if (token.type === "yandex") {
    const secretPart = secret.slice(0, 16);
    if (secretPart.length < 16) throw new Error("Yandex OTP vyžaduje alespoň 16 bajtů tajného klíče.");
    const yandexKey = new Uint8Array(await getCrypto().digest("SHA-256", concatBytes(encoder.encode(token.pin), secretPart)));
    const adjustedKey = yandexKey[0] === 0 ? yandexKey.slice(1) : yandexKey;
    const digest = await hmac(adjustedKey, counterBytes(step), token.algorithm === "MD5" ? "SHA1" : token.algorithm);
    let value = truncate64(digest) % (26n ** BigInt(token.digits));
    const chars = [];
    for (let i = 0; i < token.digits; i += 1) {
      chars.unshift(String.fromCharCode(65 + Number(value % 26n)));
      value /= 26n;
    }
    return chars.join("");
  }

  const movingFactor = token.type === "hotp" ? token.counter : step;
  const digest = await hmac(secret, counterBytes(movingFactor), token.algorithm);
  const numeric = truncate31(digest);
  if (token.type === "steam") {
    let value = numeric;
    let result = "";
    for (let i = 0; i < token.digits; i += 1) {
      result += STEAM_ALPHABET[value % STEAM_ALPHABET.length];
      value = Math.floor(value / STEAM_ALPHABET.length);
    }
    return result;
  }
  return decimalCode(numeric, token.digits);
}

export async function generateToken(token, timestampMs = Date.now()) {
  return generateTokenAt(token, timestampMs);
}

export function secondsRemaining(token, timestampMs = Date.now()) {
  if (token.type === "hotp") return null;
  const period = token.period || 30;
  return period - (Math.floor(timestampMs / 1000) % period);
}

export function toCotpBackup(tokens) {
  return {
    version: 2,
    elements: tokens.map((token) => ({
      secret: token.secret,
      issuer: token.issuer,
      label: token.label,
      digits: token.digits,
      type: token.type.toUpperCase(),
      algorithm: token.algorithm,
      period: token.period,
      counter: token.type === "hotp" ? token.counter : null,
      pin: token.pin || null,
    })),
  };
}

export function toOtpAuthUri(token) {
  const account = token.label || token.issuer || "OTP";
  const pathLabel = token.issuer ? `${token.issuer}:${account}` : account;
  const params = new URLSearchParams({
    secret: token.secret,
    algorithm: token.algorithm,
    digits: String(token.digits),
  });
  if (token.issuer) params.set("issuer", token.issuer);
  if (token.type !== "hotp") params.set("period", String(token.period));
  if (token.type === "hotp") params.set("counter", String(token.counter));
  if (token.pin) params.set("pin", token.pin);
  return `otpauth://${token.type}/${encodeURIComponent(pathLabel)}?${params.toString()}`;
}

export function toCotpOtpUriBackup(tokens) {
  return { items: tokens.map(toOtpAuthUri) };
}

export function toAegisPlainBackup(tokens) {
  return {
    version: 1,
    header: { slots: null, params: null },
    db: {
      version: 3,
      entries: tokens.map((token) => ({
        type: token.type,
        uuid: token.id,
        name: token.label,
        issuer: token.issuer,
        note: "",
        icon: token.icon?.dataBase64 ?? null,
        icon_mime: token.icon?.mimeType ?? null,
        icon_hash: token.icon?.hash ?? null,
        favorite: false,
        groups: [],
        info: {
          secret: token.secret,
          algo: token.algorithm,
          digits: token.digits,
          period: token.period,
          ...(token.type === "hotp" ? { counter: token.counter } : {}),
          ...(token.pin ? { pin: token.pin } : {}),
        },
      })),
    },
  };
}

async function aesGcmEncrypt(rawKey, nonce, plaintext) {
  const key = await getCrypto().importKey("raw", rawKey, { name: "AES-GCM" }, false, ["encrypt"]);
  const encrypted = new Uint8Array(await getCrypto().encrypt(
    { name: "AES-GCM", iv: nonce, tagLength: 128 },
    key,
    plaintext,
  ));
  return {
    ciphertext: encrypted.slice(0, -16),
    tag: encrypted.slice(-16),
  };
}

export async function toAegisEncryptedBackup(tokens, password) {
  if (typeof password !== "string" || !password.length) throw new Error("Zadejte heslo pro šifrovanou zálohu Aegis.");
  const cryptoApi = globalThis.crypto;
  if (!cryptoApi?.getRandomValues) throw new Error("Tento prohlížeč neumí bezpečně vytvořit šifrovanou zálohu.");
  const masterKey = cryptoApi.getRandomValues(new Uint8Array(32));
  const salt = cryptoApi.getRandomValues(new Uint8Array(32));
  const wrapNonce = cryptoApi.getRandomValues(new Uint8Array(12));
  const dbNonce = cryptoApi.getRandomValues(new Uint8Array(12));
  let derived;
  let clearDb;
  try {
    derived = await scrypt(encoder.encode(password), salt, 32768, 8, 1, 32);
    const wrappedKey = await aesGcmEncrypt(derived, wrapNonce, masterKey);
    clearDb = encoder.encode(JSON.stringify(toAegisPlainBackup(tokens).db));
    const encryptedDb = await aesGcmEncrypt(masterKey, dbNonce, clearDb);
    return {
      version: 1,
      header: {
        slots: [{
          type: 1,
          uuid: cryptoApi.randomUUID(),
          salt: bytesToHex(salt),
          n: 32768,
          r: 8,
          p: 1,
          key: bytesToHex(wrappedKey.ciphertext),
          key_params: { nonce: bytesToHex(wrapNonce), tag: bytesToHex(wrappedKey.tag) },
        }],
        params: { nonce: bytesToHex(dbNonce), tag: bytesToHex(encryptedDb.tag) },
      },
      db: encodeBase64(encryptedDb.ciphertext),
    };
  } finally {
    derived?.fill(0);
    clearDb?.fill(0);
    masterKey.fill(0);
  }
}

const LOCAL_SECRET_VERSION = 1;
const LOCAL_SECRET_N = 32768;
const LOCAL_SECRET_R = 8;
const LOCAL_SECRET_P = 1;
const LOCAL_SECRET_MAX_BYTES = 1024;
const LOCAL_SECRET_AAD = encoder.encode("otp-trezor:github-fine-grained-pat:v1");

export async function encryptLocalSecret(secret, password) {
  if (typeof secret !== "string" || !secret) {
    throw new Error("Fine-grained PAT má neplatnou nebo příliš velkou délku.");
  }
  const measuredBytes = encoder.encode(secret);
  const secretSize = measuredBytes.byteLength;
  measuredBytes.fill(0);
  if (secretSize > LOCAL_SECRET_MAX_BYTES) throw new Error("Fine-grained PAT má neplatnou nebo příliš velkou délku.");
  if (typeof password !== "string" || !password) throw new Error("Zadejte heslo trezoru pro šifrování PAT.");
  const cryptoApi = globalThis.crypto;
  if (!cryptoApi?.getRandomValues) throw new Error("Tento prohlížeč neumí bezpečně uložit šifrovaný PAT.");
  const salt = cryptoApi.getRandomValues(new Uint8Array(32));
  const nonce = cryptoApi.getRandomValues(new Uint8Array(12));
  let passwordBytes;
  let secretBytes;
  let derived;
  let ciphertext;
  try {
    passwordBytes = encoder.encode(password);
    secretBytes = encoder.encode(secret);
    derived = await scrypt(passwordBytes, salt, LOCAL_SECRET_N, LOCAL_SECRET_R, LOCAL_SECRET_P, 32);
    const key = await getCrypto().importKey("raw", derived, { name: "AES-GCM" }, false, ["encrypt"]);
    ciphertext = new Uint8Array(await getCrypto().encrypt({
      name: "AES-GCM", iv: nonce, additionalData: LOCAL_SECRET_AAD, tagLength: 128,
    }, key, secretBytes));
    return {
      version: LOCAL_SECRET_VERSION,
      kdf: "scrypt",
      n: LOCAL_SECRET_N,
      r: LOCAL_SECRET_R,
      p: LOCAL_SECRET_P,
      salt: encodeBase64(salt),
      nonce: encodeBase64(nonce),
      ciphertext: encodeBase64(ciphertext),
    };
  } finally {
    passwordBytes?.fill(0);
    secretBytes?.fill(0);
    derived?.fill(0);
    ciphertext?.fill(0);
    salt.fill(0);
    nonce.fill(0);
  }
}

export async function decryptLocalSecret(envelope, password) {
  const validBase64 = (value) => typeof value === "string" &&
    /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value);
  if (envelope?.version !== LOCAL_SECRET_VERSION || envelope?.kdf !== "scrypt" ||
      envelope?.n !== LOCAL_SECRET_N || envelope?.r !== LOCAL_SECRET_R || envelope?.p !== LOCAL_SECRET_P ||
      !validBase64(envelope?.salt) || !validBase64(envelope?.nonce) || !validBase64(envelope?.ciphertext)) {
    throw new Error("Uložený PAT je poškozený nebo nepodporovaného formátu.");
  }
  const salt = decodeBase64(envelope.salt);
  const nonce = decodeBase64(envelope.nonce);
  const ciphertext = decodeBase64(envelope.ciphertext);
  if (salt.length !== 32 || nonce.length !== 12 || ciphertext.length < 17 ||
      ciphertext.length > LOCAL_SECRET_MAX_BYTES + 16) {
    throw new Error("Uložený PAT je poškozený nebo nepodporovaného formátu.");
  }
  if (typeof password !== "string" || !password) throw new Error("Zadejte heslo trezoru pro odemknutí PAT.");
  let passwordBytes;
  let derived;
  let secretBytes;
  try {
    passwordBytes = encoder.encode(password);
    derived = await scrypt(passwordBytes, salt, LOCAL_SECRET_N, LOCAL_SECRET_R, LOCAL_SECRET_P, 32);
    const key = await getCrypto().importKey("raw", derived, { name: "AES-GCM" }, false, ["decrypt"]);
    secretBytes = new Uint8Array(await getCrypto().decrypt({
      name: "AES-GCM", iv: nonce, additionalData: LOCAL_SECRET_AAD, tagLength: 128,
    }, key, ciphertext));
    const secret = new TextDecoder("utf-8", { fatal: true }).decode(secretBytes);
    if (!secret) {
      throw new Error("Uložený PAT je poškozený nebo nepodporovaného formátu.");
    }
    return secret;
  } catch (error) {
    if (error?.message?.includes("poškozený") || error?.message?.includes("nepodporovaného")) throw error;
    throw new Error("Heslo trezoru je nesprávné nebo zašifrovaný PAT nelze ověřit.");
  } finally {
    passwordBytes?.fill(0);
    derived?.fill(0);
    secretBytes?.fill(0);
    salt.fill(0);
    nonce.fill(0);
    ciphertext.fill(0);
  }
}
