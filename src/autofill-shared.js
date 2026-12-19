export const PROVIDER_SITES_KEY = "otpTrezorProviderSites";

export function normalizeProviderKey(value) {
  return String(value || "Bez názvu").normalize("NFKC").trim().toLocaleLowerCase("cs");
}

export function normalizeProviderTitle(token) {
  return String(token?.issuer || token?.label || "Bez názvu").trim() || "Bez názvu";
}

export function normalizeProviderOrigin(value) {
  let url;
  try {
    const input = String(value ?? "").trim();
    url = new URL(input.includes("://") ? input : `https://${input}`);
  } catch {
    throw new Error("Zadejte platnou HTTPS adresu poskytovatele, například https://login.example.com.");
  }
  if (url.protocol !== "https:" || !url.hostname || url.username || url.password || url.port) {
    throw new Error("Přístup lze registrovat pouze pro HTTPS web bez přihlašovacích údajů a nestandardního portu.");
  }
  return url.origin;
}

export function accountsForProviderOrigin(tokens, providerSites, origin) {
  const providerKeys = new Set(
    (Array.isArray(providerSites) ? providerSites : [])
      .filter((site) => site?.origin === origin)
      .map((site) => normalizeProviderKey(site.providerKey)),
  );
  if (!providerKeys.size) return [];
  return (Array.isArray(tokens) ? tokens : [])
    .map((token, index) => ({ token, index }))
    .filter(({ token }) => token?.type !== "hotp" && providerKeys.has(normalizeProviderKey(normalizeProviderTitle(token))))
    .map(({ token, index }) => ({
      id: String(token.id ?? ""),
      index,
      issuer: normalizeProviderTitle(token),
      label: String(token.label ?? "").trim(),
      type: String(token.type ?? "totp"),
    }))
    .filter((token) => token.id);
}

export function sessionIsExpired(session, settings, now = Date.now()) {
  if (!Array.isArray(session?.tokens) || session.tokens.length === 0) return true;
  const lockMinutes = Number(settings?.autoLockMinutes ?? 5);
  if (!Number.isFinite(lockMinutes) || lockMinutes <= 0) return false;
  const lastActivity = Number(session.lastActivityAt || session.unlockedAt || 0);
  return !lastActivity || now - lastActivity > lockMinutes * 60_000;
}
