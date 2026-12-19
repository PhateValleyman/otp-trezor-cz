const DRIVE_API = "https://www.googleapis.com/drive/v3";
const DRIVE_UPLOAD_API = "https://www.googleapis.com/upload/drive/v3";
const BACKUP_NAME = "otp-trezor-vault.aegis.json";
const MAX_BACKUP_BYTES = 20 * 1024 * 1024;

function assertConfigured() {
  const clientId = globalThis.chrome?.runtime?.getManifest?.().oauth2?.client_id;
  if (!clientId || clientId.startsWith("REPLACE_WITH_")) {
    throw new Error("Google Drive není připravený: v manifestu chybí OAuth client ID pro toto ID rozšíření.");
  }
  if (!globalThis.chrome?.identity?.getAuthToken) {
    throw new Error("Tento prohlížeč nepodporuje přihlášení Google Drive přes Chrome Identity API.");
  }
}

function assertEncryptedAegisBackup(text) {
  if (typeof text !== "string" || new TextEncoder().encode(text).byteLength > MAX_BACKUP_BYTES) {
    throw new Error("Záloha je příliš velká pro bezpečné zpracování.");
  }
  let data;
  try { data = JSON.parse(text); } catch { throw new Error("Záloha není platný JSON."); }
  if (typeof data?.db !== "string" || !Array.isArray(data?.header?.slots) ||
      !data.header.slots.some((slot) => Number(slot.type) === 1)) {
    throw new Error("Do Google Drive lze uložit pouze heslem šifrovanou zálohu Aegis.");
  }
}

async function getToken(interactive) {
  assertConfigured();
  const result = await chrome.identity.getAuthToken({ interactive });
  const token = typeof result === "string" ? result : result?.token;
  if (!token) throw new Error("Google nepředal přístupový token. Zkuste přihlášení znovu.");
  return token;
}

export async function authorizeGoogleDrive() {
  return getToken(true);
}

async function authorizedFetch(url, init = {}, accessToken = null) {
  let token = accessToken ?? await getToken(true);
  const send = (accessToken) => fetch(url, {
    ...init,
    headers: {
      ...(init.headers ?? {}),
      Authorization: `Bearer ${accessToken}`,
    },
  });
  let response = await send(token);
  if (response.status === 401) {
    await chrome.identity.removeCachedAuthToken({ token });
    token = await getToken(false);
    response = await send(token);
  }
  if (!response.ok) {
    let detail = "";
    try {
      const body = await response.json();
      detail = body?.error?.message ? `: ${body.error.message}` : "";
    } catch { /* use the HTTP status below */ }
    throw new Error(`Google Drive vrátil chybu ${response.status}${detail}.`);
  }
  return response;
}

async function findBackups(accessToken = null) {
  const params = new URLSearchParams({
    spaces: "appDataFolder",
    q: `name='${BACKUP_NAME}' and trashed=false`,
    fields: "files(id,name,modifiedTime)",
    pageSize: "20",
  });
  const response = await authorizedFetch(`${DRIVE_API}/files?${params}`, {}, accessToken);
  const result = await response.json();
  const files = Array.isArray(result.files) ? result.files : [];
  return files.sort((a, b) => String(b.modifiedTime ?? "").localeCompare(String(a.modifiedTime ?? "")));
}

function assertResponseSize(response) {
  const length = Number(response.headers.get("content-length") ?? 0);
  if (length > MAX_BACKUP_BYTES) throw new Error("Záloha na Google Drive překračuje limit 20 MiB.");
}

export async function downloadEncryptedBackup(accessToken = null) {
  const files = await findBackups(accessToken);
  if (!files.length) return null;
  const file = files[0];
  const response = await authorizedFetch(`${DRIVE_API}/files/${encodeURIComponent(file.id)}?alt=media`, {}, accessToken);
  assertResponseSize(response);
  const content = await response.text();
  assertEncryptedAegisBackup(content);
  return { content, modifiedTime: file.modifiedTime ?? null };
}

export async function uploadEncryptedBackup(text, accessToken = null) {
  assertEncryptedAegisBackup(text);
  const files = await findBackups(accessToken);
  const existing = files[0];
  if (existing) {
    const url = `${DRIVE_UPLOAD_API}/files/${encodeURIComponent(existing.id)}?uploadType=media`;
    const response = await authorizedFetch(url, {
      method: "PATCH",
      headers: { "Content-Type": "application/json; charset=UTF-8" },
      body: text,
    }, accessToken);
    const metadata = await response.json();
    return { id: metadata.id ?? existing.id, modifiedTime: metadata.modifiedTime ?? null, created: false };
  }

  const boundary = `otp_trezor_${crypto.randomUUID().replaceAll("-", "")}`;
  const metadata = JSON.stringify({
    name: BACKUP_NAME,
    mimeType: "application/json",
    parents: ["appDataFolder"],
  });
  const body = [
    `--${boundary}`,
    "Content-Type: application/json; charset=UTF-8",
    "",
    metadata,
    `--${boundary}`,
    "Content-Type: application/json; charset=UTF-8",
    "",
    text,
    `--${boundary}--`,
    "",
  ].join("\r\n");
  const response = await authorizedFetch(`${DRIVE_UPLOAD_API}/files?uploadType=multipart&fields=id,name,modifiedTime`, {
    method: "POST",
    headers: { "Content-Type": `multipart/related; boundary=${boundary}` },
    body,
  }, accessToken);
  const created = await response.json();
  return { id: created.id, modifiedTime: created.modifiedTime ?? null, created: true };
}
