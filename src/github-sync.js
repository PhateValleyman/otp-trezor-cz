const API_ROOT = "https://api.github.com";
const API_VERSION = "2026-03-10";
const BACKUP_PATH = "otp-trezor-vault.aegis.json";
const MAX_BACKUP_BYTES = 20 * 1024 * 1024;

function assertRepository(owner, repo) {
  const valid = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/.test(String(owner ?? "")) &&
    /^[A-Za-z0-9_.-]{1,100}$/.test(String(repo ?? ""));
  if (!valid) throw new Error("Cíl synchronizace GitHubu není platný.");
}

function assertEncryptedAegisBackup(text) {
  if (typeof text !== "string" || new TextEncoder().encode(text).byteLength > MAX_BACKUP_BYTES) {
    throw new Error("Záloha je příliš velká (limit 20 MiB).");
  }
  let data;
  try { data = JSON.parse(text); } catch { throw new Error("Záloha není platný JSON."); }
  const hex = (value, length) => typeof value === "string" && new RegExp(`^[0-9a-f]{${length}}$`, "i").test(value);
  const slot = data?.header?.slots?.find((item) => Number(item.type) === 1);
  const params = data?.header?.params;
  const validSlot = slot && hex(slot.salt, 64) && hex(slot.key, 64) &&
    hex(slot.key_params?.nonce, 24) && hex(slot.key_params?.tag, 32) &&
    Number.isSafeInteger(Number(slot.n)) && Number(slot.n) > 1 &&
    Number.isSafeInteger(Number(slot.r)) && Number(slot.r) > 0 &&
    Number.isSafeInteger(Number(slot.p)) && Number(slot.p) > 0;
  const validCiphertext = typeof data?.db === "string" && data.db.length > 0 && data.db.length % 4 === 0 &&
    /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(data.db);
  if (Number(data?.version) !== 1 || !validCiphertext || !validSlot ||
      !hex(params?.nonce, 24) || !hex(params?.tag, 32)) {
    throw new Error("Na GitHub lze uložit pouze heslem šifrovanou zálohu Aegis.");
  }
}

function apiHeaders(token, extra = {}) {
  return {
    Accept: "application/vnd.github+json",
    Authorization: `Bearer ${token}`,
    "X-GitHub-Api-Version": API_VERSION,
    ...extra,
  };
}

async function readError(response, context) {
  if (response.status === 401) {
    return new Error("Fine-grained PAT je neplatný, vypršel nebo byl odvolán. Zadejte v nastavení nový token.");
  }
  if (response.status === 403) {
    let detail = "";
    try {
      const body = await response.json();
      if (typeof body?.message === "string") detail = ` ${body.message}`;
    } catch { /* status below is enough */ }
    return new Error(`GitHub zamítl přístup. Ověřte PAT pro vlastníka PhateValleyman, výběr repozitáře otp-trezor-vault a oprávnění Contents: Read and write.${detail ? ` (${detail})` : ""}`);
  }
  if (response.status === 404) {
    return new Error("Repozitář nebo záložní soubor nebyl nalezen, případně PAT nemá přístup k vybranému repozitáři.");
  }
  let detail = "";
  try {
    const body = await response.json();
    if (typeof body?.message === "string") detail = body.message;
  } catch { /* status below is enough */ }
  return new Error(`${context} (HTTP ${response.status})${detail ? `: ${detail}` : ""}.`);
}

function repositoryUrl(owner, repo, path = "") {
  const base = `${API_ROOT}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`;
  if (!path) return base;
  const safePath = path.split("/").map(encodeURIComponent).join("/");
  return `${base}/contents/${safePath}`;
}

async function githubJson(url, token, init = {}, context = "Požadavek GitHubu selhal") {
  const response = await fetch(url, {
    ...init,
    headers: apiHeaders(token, init.headers ?? {}),
  });
  if (!response.ok) throw await readError(response, context);
  return response.json();
}

async function assertPrivateRepository(owner, repo, token) {
  assertRepository(owner, repo);
  const metadata = await githubJson(repositoryUrl(owner, repo), token, {}, "Nepodařilo se ověřit GitHub repozitář");
  if (metadata.private !== true) throw new Error("Cílový GitHub repozitář musí být soukromý.");
}

function encodeBase64(text) {
  const bytes = new TextEncoder().encode(text);
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
  }
  return btoa(binary);
}

function decodeBase64Utf8(value) {
  const binary = atob(String(value).replace(/\s/g, ""));
  const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
  return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
}

async function getExistingFile(owner, repo, token) {
  const response = await fetch(repositoryUrl(owner, repo, BACKUP_PATH), {
    headers: apiHeaders(token),
  });
  if (response.status === 404) return null;
  if (!response.ok) throw await readError(response, "Nepodařilo se načíst stav zálohy");
  return response.json();
}

export async function uploadEncryptedBackup(owner, repo, text, token) {
  assertEncryptedAegisBackup(text);
  if (typeof token !== "string" || !token) throw new Error("Nejprve zadejte nebo odemkněte uložený fine-grained PAT.");
  await assertPrivateRepository(owner, repo, token);
  const existing = await getExistingFile(owner, repo, token);
  const payload = {
    message: "Update encrypted OTP vault backup",
    content: encodeBase64(text),
    ...(existing?.sha ? { sha: existing.sha } : {}),
  };
  const result = await githubJson(repositoryUrl(owner, repo, BACKUP_PATH), token, {
    method: "PUT",
    headers: { "Content-Type": "application/json; charset=UTF-8" },
    body: JSON.stringify(payload),
  }, "Nepodařilo se nahrát šifrovanou zálohu");
  return {
    created: !existing,
    path: result.content?.path ?? BACKUP_PATH,
    commitUrl: result.commit?.html_url ?? null,
  };
}

export async function downloadEncryptedBackup(owner, repo, token) {
  if (typeof token !== "string" || !token) throw new Error("Nejprve zadejte nebo odemkněte uložený fine-grained PAT.");
  await assertPrivateRepository(owner, repo, token);
  const existing = await getExistingFile(owner, repo, token);
  if (!existing) return null;
  if (Number(existing.size) > MAX_BACKUP_BYTES) throw new Error("Záloha na GitHubu překračuje limit 20 MiB.");

  let content;
  if (existing.encoding === "base64" && typeof existing.content === "string") {
    content = decodeBase64Utf8(existing.content);
  } else {
    const response = await fetch(repositoryUrl(owner, repo, BACKUP_PATH), {
      headers: apiHeaders(token, { Accept: "application/vnd.github.raw+json" }),
    });
    if (!response.ok) throw await readError(response, "Nepodařilo se stáhnout zálohu");
    const length = Number(response.headers?.get?.("content-length") ?? 0);
    if (length > MAX_BACKUP_BYTES) throw new Error("Záloha na GitHubu překračuje limit 20 MiB.");
    content = await response.text();
  }
  assertEncryptedAegisBackup(content);
  return { content, path: existing.path ?? BACKUP_PATH };
}

export const githubSyncConstants = Object.freeze({
  apiRoot: API_ROOT,
  apiVersion: API_VERSION,
  backupPath: BACKUP_PATH,
  maxBackupBytes: MAX_BACKUP_BYTES,
});
