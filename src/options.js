import { decryptLocalSecret, encryptLocalSecret, importBackup, toAegisEncryptedBackup } from "./core.js";
import { downloadEncryptedBackup, uploadEncryptedBackup } from "./github-sync.js";
import { normalizeProviderKey, normalizeProviderOrigin, normalizeProviderTitle, PROVIDER_SITES_KEY, sessionIsExpired } from "./autofill-shared.js";

const $ = (selector) => document.querySelector(selector);
const SETTINGS_KEY = "otpTrezorSettings";
const SESSION_KEY = "otpTrezorSession";
const GITHUB_SESSION_KEY = "otpTrezorGithubPatSession";
const LEGACY_GITHUB_SESSION_KEY = "otpTrezorGithubSession";
const GITHUB_PAT_STORAGE_KEY = "otpTrezorGithubPatEncrypted";
const REPOSITORY = Object.freeze({ owner: "PhateValleyman", repo: "otp-trezor-vault" });
const DEFAULT_SETTINGS = { theme: "system", autoLockMinutes: 5, hideCodes: false };
let settings = { ...DEFAULT_SETTINGS };
let hasEncryptedGithubPat = false;
let providerSites = [];
let providerGroups = [];

function applyTheme() {
  document.documentElement.dataset.theme = settings.theme;
}

function setMessage(selector, text, bad = false) {
  const message = $(selector);
  message.textContent = text;
  message.classList.toggle("error", bad);
}

function getSettingsFromForm() {
  return {
    theme: $("#theme").value,
    autoLockMinutes: Number($("#autoLock").value),
    hideCodes: $("#hideCodes").checked,
  };
}

async function persistSettings(showMessage = true) {
  settings = getSettingsFromForm();
  await chrome.storage.local.set({ [SETTINGS_KEY]: settings });
  applyTheme();
  if (showMessage) setMessage("#settingsMessage", "Nastavení bylo uloženo.");
}

async function loadSettings() {
  await chrome.storage.session.remove(LEGACY_GITHUB_SESSION_KEY);
  const result = await chrome.storage.local.get([SETTINGS_KEY, GITHUB_PAT_STORAGE_KEY]);
  const previous = result[SETTINGS_KEY] ?? {};
  settings = {
    theme: ["system", "light", "dark"].includes(previous.theme) ? previous.theme : DEFAULT_SETTINGS.theme,
    autoLockMinutes: [0, 1, 5, 15].includes(Number(previous.autoLockMinutes)) ? Number(previous.autoLockMinutes) : DEFAULT_SETTINGS.autoLockMinutes,
    hideCodes: Boolean(previous.hideCodes),
  };
  if (Object.keys(previous).some((key) => !(key in settings))) {
    await chrome.storage.local.set({ [SETTINGS_KEY]: settings });
  }
  hasEncryptedGithubPat = Boolean(result[GITHUB_PAT_STORAGE_KEY]);
  $("#theme").value = settings.theme;
  $("#autoLock").value = String(settings.autoLockMinutes);
  $("#hideCodes").checked = settings.hideCodes;
  applyTheme();
  await updateGithubAuthState();
  await loadProviderSites();
}

async function loadProviderSites() {
  const [local, sessionResult] = await Promise.all([
    chrome.storage.local.get(PROVIDER_SITES_KEY),
    chrome.storage.session.get(SESSION_KEY),
  ]);
  providerSites = (Array.isArray(local[PROVIDER_SITES_KEY]) ? local[PROVIDER_SITES_KEY] : [])
    .filter((site) => {
      try { return site?.origin === normalizeProviderOrigin(site.origin) && typeof site.providerKey === "string"; }
      catch { return false; }
    });

  const session = sessionResult[SESSION_KEY];
  const tokens = sessionIsExpired(session, settings) ? [] : session.tokens;
  const groups = new Map();
  for (const token of tokens) {
    if (token.type === "hotp") continue;
    const title = normalizeProviderTitle(token);
    const key = normalizeProviderKey(title);
    if (!groups.has(key)) groups.set(key, { key, title });
  }
  providerGroups = [...groups.values()].sort((a, b) => a.title.localeCompare(b.title, "cs"));

  const select = $("#providerSiteProvider");
  select.replaceChildren();
  const placeholder = document.createElement("option");
  placeholder.value = "";
  placeholder.textContent = providerGroups.length ? "Vyberte poskytovatele…" : "Odemkněte trezor s TOTP účty";
  select.append(placeholder);
  for (const group of providerGroups) {
    const option = document.createElement("option");
    option.value = group.key;
    option.textContent = group.title;
    select.append(option);
  }
  select.disabled = providerGroups.length === 0;
  $("#providerSiteAddButton").disabled = providerGroups.length === 0;
  await renderProviderSites();
}

async function renderProviderSites() {
  const list = $("#providerSitesList");
  list.replaceChildren();
  if (!providerSites.length) {
    const empty = document.createElement("p");
    empty.className = "provider-sites-empty";
    empty.textContent = "Zatím není přiřazen žádný web.";
    list.append(empty);
    return;
  }
  for (const site of providerSites) {
    const row = document.createElement("div");
    row.className = "provider-site-row";
    const details = document.createElement("div");
    details.className = "provider-site-details";
    const provider = document.createElement("strong");
    provider.textContent = site.providerTitle || site.providerKey;
    const origin = document.createElement("span");
    origin.textContent = site.origin;
    const permission = document.createElement("small");
    permission.textContent = await chrome.permissions.contains({ origins: [`${site.origin}/*`] })
      ? "Přístup povolen"
      : "Přístup odebrán — přiřaďte web znovu";
    details.append(provider, origin, permission);
    const remove = document.createElement("button");
    remove.type = "button";
    remove.className = "small-action-button";
    remove.textContent = "Odebrat";
    remove.setAttribute("aria-label", `Odebrat web ${site.origin} pro ${site.providerTitle || site.providerKey}`);
    remove.addEventListener("click", () => { void removeProviderSite(site); });
    row.append(details, remove);
    list.append(row);
  }
}

async function addProviderSite() {
  const providerKey = $("#providerSiteProvider").value;
  const group = providerGroups.find((item) => item.key === providerKey);
  if (!group) {
    setMessage("#providerSitesMessage", "Vyberte poskytovatele z odemčeného trezoru.", true);
    return;
  }
  let origin;
  try { origin = normalizeProviderOrigin($("#providerSiteOrigin").value); }
  catch (error) {
    setMessage("#providerSitesMessage", error instanceof Error ? error.message : "Adresa webu není platná.", true);
    return;
  }

  const pattern = `${origin}/*`;
  let granted = false;
  try { granted = await chrome.permissions.request({ origins: [pattern] }); }
  catch {
    setMessage("#providerSitesMessage", "Přístup k webu nebyl povolen. Zkuste jej přidat znovu.", true);
    return;
  }
  if (!granted) {
    setMessage("#providerSitesMessage", `Pro rozpoznávání na ${origin} je potřeba povolit přístup k této doméně.`, true);
    return;
  }

  const duplicate = providerSites.some((site) => site.origin === origin && site.providerKey === group.key);
  if (!duplicate) {
    providerSites = [...providerSites, { providerKey: group.key, providerTitle: group.title, origin }];
    await chrome.storage.local.set({ [PROVIDER_SITES_KEY]: providerSites });
  }
  $("#providerSiteOrigin").value = "";
  await renderProviderSites();
  setMessage("#providerSitesMessage", `Web ${origin} je přiřazen k poskytovateli ${group.title}.`);
}

async function removeProviderSite(site) {
  providerSites = providerSites.filter((item) => item !== site);
  await chrome.storage.local.set({ [PROVIDER_SITES_KEY]: providerSites });
  if (!providerSites.some((item) => item.origin === site.origin)) {
    await chrome.permissions.remove({ origins: [`${site.origin}/*`] });
  }
  await renderProviderSites();
  setMessage("#providerSitesMessage", `Web ${site.origin} byl odebrán.`);
}

async function saveSettings() {
  await persistSettings();
}

async function clearVault() {
  await chrome.storage.session.remove(SESSION_KEY);
  setMessage("#settingsMessage", "Odemčený trezor byl vymazán z paměťové relace.");
}

function clearSyncPasswords() {
  $("#githubPassword").value = "";
  $("#githubPasswordConfirm").value = "";
}

async function getGithubSession() {
  const result = await chrome.storage.session.get(GITHUB_SESSION_KEY);
  const session = result[GITHUB_SESSION_KEY];
  if (typeof session?.accessToken !== "string" || !session.accessToken) {
    if (session) await chrome.storage.session.remove(GITHUB_SESSION_KEY);
    return null;
  }
  return session;
}

async function updateGithubAuthState() {
  const [session, local] = await Promise.all([
    getGithubSession(),
    chrome.storage.local.get(GITHUB_PAT_STORAGE_KEY),
  ]);
  hasEncryptedGithubPat = Boolean(local[GITHUB_PAT_STORAGE_KEY]);
  const connected = Boolean(session?.accessToken);
  $("#githubUploadButton").disabled = !connected;
  $("#githubDownloadButton").disabled = !connected;
  $("#githubDisconnectButton").disabled = !connected;
  $("#githubPatUnlockButton").disabled = !hasEncryptedGithubPat;
  $("#githubForgetButton").disabled = !hasEncryptedGithubPat;
  if (connected) {
    setMessage("#githubAuthMessage", "PAT je odemčený pro tuto relaci prohlížeče.");
  } else if (hasEncryptedGithubPat) {
    setMessage("#githubAuthMessage", "Uložený PAT je šifrovaný. Po restartu prohlížeče jej odemkněte heslem trezoru.");
  } else {
    setMessage("#githubAuthMessage", "Fine-grained PAT zatím není uložen.");
  }
}

function getRepositorySettings() {
  return REPOSITORY;
}

async function getAccessToken() {
  const session = await getGithubSession();
  if (!session?.accessToken) throw new Error("Nejprve zadejte nebo odemkněte uložený fine-grained PAT.");
  return session.accessToken;
}

async function saveGithubPat() {
  const pat = $("#githubPatInput").value.trim();
  const password = $("#githubPassword").value;
  if (!pat) {
    setMessage("#githubAuthMessage", "Zadejte fine-grained PAT vytvořený ve svém GitHub účtu.", true);
    return;
  }
  if (password.length < 8) {
    setMessage("#githubAuthMessage", "Zadejte heslo trezoru (alespoň 8 znaků), kterým se PAT zašifruje.", true);
    return;
  }

  const button = $("#githubPatSaveButton");
  button.disabled = true;
  button.textContent = "Šifruji a ukládám…";
  try {
    const encryptedPat = await encryptLocalSecret(pat, password);
    await chrome.storage.local.set({ [GITHUB_PAT_STORAGE_KEY]: encryptedPat });
    await chrome.storage.session.set({ [GITHUB_SESSION_KEY]: { accessToken: pat, unlockedAt: Date.now() } });
    hasEncryptedGithubPat = true;
    setMessage("#githubSyncMessage", "PAT je uložen pouze šifrovaně a odemčen pro tuto relaci.");
  } catch (error) {
    setMessage("#githubAuthMessage", error instanceof Error ? error.message : "PAT se nepodařilo šifrovaně uložit.", true);
  } finally {
    $("#githubPatInput").value = "";
    clearSyncPasswords();
    button.disabled = false;
    button.textContent = "Uložit PAT šifrovaně a odemknout";
    await updateGithubAuthState();
  }
}

async function unlockGithubPat() {
  const password = $("#githubPassword").value;
  if (password.length < 8) {
    setMessage("#githubAuthMessage", "Zadejte heslo trezoru použité při uložení PAT.", true);
    return;
  }
  const result = await chrome.storage.local.get(GITHUB_PAT_STORAGE_KEY);
  const envelope = result[GITHUB_PAT_STORAGE_KEY];
  if (!envelope) {
    hasEncryptedGithubPat = false;
    await updateGithubAuthState();
    setMessage("#githubAuthMessage", "Na tomto zařízení není uložený šifrovaný PAT.", true);
    clearSyncPasswords();
    return;
  }
  const button = $("#githubPatUnlockButton");
  button.disabled = true;
  button.textContent = "Odemykám…";
  try {
    const pat = await decryptLocalSecret(envelope, password);
    await chrome.storage.session.set({ [GITHUB_SESSION_KEY]: { accessToken: pat, unlockedAt: Date.now() } });
    setMessage("#githubSyncMessage", "Uložený PAT byl odemčen pro tuto relaci.");
  } catch (error) {
    setMessage("#githubAuthMessage", error instanceof Error ? error.message : "Uložený PAT se nepodařilo odemknout.", true);
  } finally {
    clearSyncPasswords();
    button.disabled = false;
    button.textContent = "Odemknout uložený PAT";
    await updateGithubAuthState();
  }
}

async function disconnectGithub() {
  await chrome.storage.session.remove([GITHUB_SESSION_KEY, LEGACY_GITHUB_SESSION_KEY]);
  setMessage("#githubSyncMessage", "PAT byl odpojen z paměťové relace; šifrovaná kopie zůstává uložená.");
  await updateGithubAuthState();
}

async function forgetGithubPat() {
  if (!hasEncryptedGithubPat) return;
  if (!window.confirm("Zapomenout místně uložený šifrovaný PAT a odpojit jeho relaci? GitHub token se tím neodvolá.")) return;
  await chrome.storage.local.remove(GITHUB_PAT_STORAGE_KEY);
  await chrome.storage.session.remove([GITHUB_SESSION_KEY, LEGACY_GITHUB_SESSION_KEY]);
  hasEncryptedGithubPat = false;
  clearSyncPasswords();
  setMessage("#githubSyncMessage", "Místní šifrovaný PAT byl zapomenut. Token můžete případně odvolat také v GitHubu.");
  await updateGithubAuthState();
}

async function getCurrentVault() {
  const sessionResult = await chrome.storage.session.get(SESSION_KEY);
  const current = sessionResult[SESSION_KEY];
  if (!Array.isArray(current?.tokens) || current.tokens.length === 0) {
    throw new Error("Nejdříve odemkněte nebo importujte trezor v hlavním okně rozšíření.");
  }
  return current;
}

async function uploadCurrentVault() {
  const password = $("#githubPassword").value;
  if (password.length < 8) {
    setMessage("#githubSyncMessage", "Heslo synchronizace musí mít alespoň 8 znaků.", true);
    return;
  }
  if (password !== $("#githubPasswordConfirm").value) {
    setMessage("#githubSyncMessage", "Potvrzení hesla synchronizace nesouhlasí.", true);
    return;
  }
  let token;
  let vault;
  try {
    token = await getAccessToken();
    vault = await getCurrentVault();
  } catch (error) {
    setMessage("#githubSyncMessage", error.message, true);
    return;
  }
  const { owner, repo } = getRepositorySettings();
  if (!window.confirm(`Nahrát aktuální trezor do soukromého repozitáře ${owner}/${repo}? Uloží se pouze heslem šifrovaný Aegis JSON. Nový commit ponechá starší šifrovanou verzi v historii repozitáře.`)) {
    clearSyncPasswords();
    return;
  }

  const button = $("#githubUploadButton");
  button.disabled = true;
  button.textContent = "Šifruji a nahrávám…";
  setMessage("#githubSyncMessage", "Připravuji šifrovanou zálohu…");
  try {
    const encrypted = await toAegisEncryptedBackup(vault.tokens, password);
    const result = await uploadEncryptedBackup(owner, repo, JSON.stringify(encrypted), token);
    setMessage("#githubSyncMessage", result.created
      ? `Šifrovaná záloha byla nahrána do ${owner}/${repo}.`
      : `Šifrovaná záloha v ${owner}/${repo} byla nahrazena; předchozí commit zůstává v historii.`);
  } catch (error) {
    setMessage("#githubSyncMessage", error instanceof Error ? error.message : "Nahrání na GitHub se nezdařilo.", true);
  } finally {
    clearSyncPasswords();
    button.textContent = "Nahrát aktuální trezor";
    await updateGithubAuthState();
  }
}

async function replaceFromGithub() {
  const password = $("#githubPassword").value;
  if (password.length < 8) {
    setMessage("#githubSyncMessage", "Zadejte heslo použité při šifrování této synchronizované zálohy.", true);
    return;
  }
  let token;
  try {
    token = await getAccessToken();
  } catch (error) {
    setMessage("#githubSyncMessage", error.message, true);
    return;
  }
  const { owner, repo } = getRepositorySettings();
  const button = $("#githubDownloadButton");
  button.disabled = true;
  button.textContent = "Stahuji a ověřuji…";
  setMessage("#githubSyncMessage", "Stahuji šifrovanou kopii z GitHubu…");
  try {
    const backup = await downloadEncryptedBackup(owner, repo, token);
    if (!backup) {
      setMessage("#githubSyncMessage", "V repozitáři zatím není synchronizovaná záloha.", true);
      return;
    }
    const imported = await importBackup(backup.content, password);
    const currentResult = await chrome.storage.session.get(SESSION_KEY);
    const current = currentResult[SESSION_KEY];
    if (Array.isArray(current?.tokens) && current.tokens.length > 0 &&
        !window.confirm("Nahradit právě odemčený místní trezor kopií z GitHubu? Změny, které nejsou v záloze, se ztratí.")) return;
    const now = Date.now();
    await chrome.storage.session.set({
      [SESSION_KEY]: { tokens: imported.tokens, unlockedAt: now, lastActivityAt: now },
    });
    setMessage("#githubSyncMessage", `Trezor byl nahrazen kopií z ${owner}/${repo} (${imported.tokens.length} položek). Otevřete znovu hlavní okno rozšíření.`);
  } catch (error) {
    setMessage("#githubSyncMessage", error instanceof Error ? error.message : "Obnovení z GitHubu se nezdařilo.", true);
  } finally {
    clearSyncPasswords();
    button.textContent = "Nahradit trezor kopií z GitHubu";
    await updateGithubAuthState();
  }
}

$("#saveButton").addEventListener("click", () => { void saveSettings(); });
$("#clearButton").addEventListener("click", () => { void clearVault(); });
$("#providerSiteAddButton").addEventListener("click", () => { void addProviderSite(); });
$("#githubPatSaveButton").addEventListener("click", () => { void saveGithubPat(); });
$("#githubPatUnlockButton").addEventListener("click", () => { void unlockGithubPat(); });
$("#githubDisconnectButton").addEventListener("click", () => { void disconnectGithub(); });
$("#githubForgetButton").addEventListener("click", () => { void forgetGithubPat(); });
$("#githubUploadButton").addEventListener("click", () => { void uploadCurrentVault(); });
$("#githubDownloadButton").addEventListener("click", () => { void replaceFromGithub(); });
$("#backButton").addEventListener("click", () => {
  window.location.href = chrome.runtime.getURL("popup.html");
});
void loadSettings();
