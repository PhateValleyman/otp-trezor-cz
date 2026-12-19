import { generateToken } from "./core.js";
import { accountsForProviderOrigin, PROVIDER_SITES_KEY, sessionIsExpired } from "./autofill-shared.js";

const SESSION_KEY = "otpTrezorSession";
const SETTINGS_KEY = "otpTrezorSettings";
const CONTENT_SCRIPT_ID = "otp-trezor-autofill";
let syncQueue = Promise.resolve();

function originPattern(origin) {
  return `${origin}/*`;
}

async function getRegisteredSites() {
  const result = await chrome.storage.local.get(PROVIDER_SITES_KEY);
  return Array.isArray(result[PROVIDER_SITES_KEY]) ? result[PROVIDER_SITES_KEY] : [];
}

async function syncContentScripts() {
  const sites = await getRegisteredSites();
  const origins = [...new Set(sites.map((site) => site?.origin).filter((origin) => {
    try { return new URL(origin).protocol === "https:"; } catch { return false; }
  }))];
  const permitted = [];
  for (const origin of origins) {
    if (await chrome.permissions.contains({ origins: [originPattern(origin)] })) permitted.push(origin);
  }

  try {
    await chrome.scripting.unregisterContentScripts({ ids: [CONTENT_SCRIPT_ID] });
  } catch {
    // The extension may not have registered this script yet.
  }

  if (!permitted.length) return;
  const matches = permitted.map(originPattern);
  await chrome.scripting.registerContentScripts([{
    id: CONTENT_SCRIPT_ID,
    matches,
    js: ["content-autofill.js"],
    runAt: "document_idle",
    persistAcrossSessions: true,
    world: "ISOLATED",
  }]);

  // Also activate the feature in already-open tabs for newly registered sites.
  for (const pattern of matches) {
    const tabs = await chrome.tabs.query({ url: pattern });
    for (const tab of tabs) {
      if (!Number.isInteger(tab.id)) continue;
      try {
        await chrome.scripting.executeScript({ target: { tabId: tab.id }, files: ["content-autofill.js"] });
      } catch {
        // Restricted browser pages and tabs that navigated during registration are skipped.
      }
    }
  }
}

function queueContentScriptSync() {
  const pending = syncQueue.then(syncContentScripts, syncContentScripts);
  syncQueue = pending.catch(() => {});
  return pending;
}

function senderOrigin(sender) {
  if (sender.id !== chrome.runtime.id || !sender.url) return null;
  try {
    const url = new URL(sender.url);
    return url.protocol === "https:" ? url.origin : null;
  } catch {
    return null;
  }
}

async function getAuthorizedContext(sender) {
  const origin = senderOrigin(sender);
  if (!origin) return { origin: null, accounts: [], locked: true };

  const [sites, settingsResult, sessionResult] = await Promise.all([
    getRegisteredSites(),
    chrome.storage.local.get(SETTINGS_KEY),
    chrome.storage.session.get(SESSION_KEY),
  ]);
  if (!sites.some((site) => site?.origin === origin) ||
      !(await chrome.permissions.contains({ origins: [originPattern(origin)] }))) {
    return { origin: null, accounts: [], locked: true };
  }

  const session = sessionResult[SESSION_KEY];
  if (sessionIsExpired(session, settingsResult[SETTINGS_KEY])) {
    if (session) await chrome.storage.session.remove(SESSION_KEY);
    return { origin, accounts: [], locked: true };
  }

  return {
    origin,
    sites,
    session,
    accounts: accountsForProviderOrigin(session.tokens, sites, origin),
    locked: false,
  };
}

async function listAccounts(sender) {
  const context = await getAuthorizedContext(sender);
  if (!context.origin || context.locked) return { locked: true, accounts: [] };
  const titles = context.accounts.map((account) => account.label && account.label.toLocaleLowerCase("cs") !== account.issuer.toLocaleLowerCase("cs")
    ? `${account.issuer} · ${account.label}`
    : account.issuer);
  const counts = new Map();
  for (const title of titles) counts.set(title, (counts.get(title) ?? 0) + 1);
  const seen = new Map();
  const accounts = context.accounts.map((account, index) => {
    const title = titles[index];
    const duplicateIndex = (seen.get(title) ?? 0) + 1;
    seen.set(title, duplicateIndex);
    return { id: String(account.index), title: counts.get(title) > 1 ? `${title} · účet ${duplicateIndex}` : title };
  });
  return { locked: false, accounts };
}

async function getCode(sender, accountIndex) {
  const context = await getAuthorizedContext(sender);
  if (!context.origin || context.locked) throw new Error("Odemkněte OTP trezor a zkuste to znovu.");
  const index = Number(accountIndex);
  const selected = Number.isSafeInteger(index) ? context.session.tokens[index] : null;
  if (!selected || !context.accounts.some((account) => account.index === index)) {
    throw new Error("Vybraný účet není pro tento web povolený.");
  }
  const now = Date.now();
  context.session.lastActivityAt = now;
  await chrome.storage.session.set({ [SESSION_KEY]: context.session });
  return { code: await generateToken(selected, now) };
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message?.type === "otp-trezor:list-accounts") {
    void listAccounts(sender).then(sendResponse).catch(() => sendResponse({ locked: true, accounts: [] }));
    return true;
  }
  if (message?.type === "otp-trezor:get-code") {
    void getCode(sender, message.accountId)
      .then((result) => sendResponse({ ok: true, ...result }))
      .catch((error) => sendResponse({ ok: false, error: error instanceof Error ? error.message : "Kód se nepodařilo vytvořit." }));
    return true;
  }
  return false;
});

chrome.runtime.onInstalled.addListener(() => { void queueContentScriptSync(); });
chrome.runtime.onStartup.addListener(() => { void queueContentScriptSync(); });
chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName === "local" && changes[PROVIDER_SITES_KEY]) void queueContentScriptSync();
});
chrome.permissions.onAdded.addListener(() => { void queueContentScriptSync(); });
chrome.permissions.onRemoved.addListener(() => { void queueContentScriptSync(); });

void queueContentScriptSync();
