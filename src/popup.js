import { areDuplicateEntries, generateToken, importBackup, normalizeOtpEntry, secondsRemaining, toAegisEncryptedBackup, toAegisPlainBackup, toCotpBackup, toCotpOtpUriBackup, toOtpAuthUri } from "./core.js";
import { providerIconFor } from "./provider-icons.js";
import QRCode from "qrcode-generator";

const $ = (selector) => document.querySelector(selector);
const gate = $("#gate");
const vault = $("#vault");
const message = $("#message");
const tokenList = $("#tokenList");
const emptyState = $("#emptyState");
const fileInput = $("#backupFile");
const fileLabel = $("#fileLabel");
const backupText = $("#backupText");
const passwordInput = $("#password");
const SESSION_KEY = "otpTrezorSession";
const SETTINGS_KEY = "otpTrezorSettings";
const PROVIDER_ORDER_KEY = "otpTrezorProviderOrder";
const PERSISTENT_VAULT_KEY = "otpTrezorEncryptedVault";
const DEFAULT_SETTINGS = { theme: "system", autoLockMinutes: 5, hideCodes: false };

let settings = { ...DEFAULT_SETTINGS };
let session = null;
let ticker = null;
let editingToken = null;
let providerOrder = [];
let hasPersistentVault = false;

function flash(target, text, bad = false) {
  target.textContent = text;
  target.classList.toggle("error", bad);
}

function applyTheme() {
  document.documentElement.dataset.theme = settings.theme;
  document.documentElement.dataset.hideCodes = String(Boolean(settings.hideCodes));
}

function updatePersistentVaultControls() {
  $("#rememberedVaultPanel").classList.toggle("hidden", !hasPersistentVault);
  $("#rememberVaultButton").textContent = hasPersistentVault ? "Aktualizovat" : "Uchovat";
}

async function loadSettings() {
  const result = await chrome.storage.local.get([SETTINGS_KEY, PROVIDER_ORDER_KEY, PERSISTENT_VAULT_KEY]);
  settings = { ...DEFAULT_SETTINGS, ...(result[SETTINGS_KEY] ?? {}) };
  providerOrder = Array.isArray(result[PROVIDER_ORDER_KEY]) ? result[PROVIDER_ORDER_KEY] : [];
  hasPersistentVault = typeof result[PERSISTENT_VAULT_KEY] === "string";
  applyTheme();
  updatePersistentVaultControls();
}

async function persistSession() {
  if (session) await chrome.storage.session.set({ [SESSION_KEY]: session });
}

async function lockVault() {
  if (ticker) clearInterval(ticker);
  ticker = null;
  session = null;
  await chrome.storage.session.remove(SESSION_KEY);
  vault.classList.add("hidden");
  gate.classList.remove("hidden");
  tokenList.replaceChildren();
  backupText.value = "";
  passwordInput.value = "";
  $("#exportPassword").value = "";
  $("#exportPasswordConfirm").value = "";
  fileInput.value = "";
  fileLabel.textContent = "Vyberte nebo sem přetáhněte JSON zálohu";
  flash(message, "Trezor je zamknutý.");
}

function touchSession() {
  if (!session) return;
  session.lastActivityAt = Date.now();
  void persistSession();
}

function isExpired(value) {
  const limit = Number(settings.autoLockMinutes);
  return limit > 0 && Date.now() - Number(value.lastActivityAt || value.unlockedAt || 0) > limit * 60_000;
}

function codeDisplay(value) {
  if (value.length > 4) {
    const first = Math.ceil(value.length / 2);
    return `${value.slice(0, first)} ${value.slice(first)}`;
  }
  return value;
}

function tokenTitle(token) {
  return token.issuer || token.label || "Bez názvu";
}

function tokenSubtitle(token) {
  if (token.issuer && token.label) return token.label;
  if (!token.issuer && token.label) return "";
  return token.type.toUpperCase();
}

async function copyCodeAndReturn(code) {
  const raw = code.dataset.raw;
  if (!raw) {
    flash($("#vaultNotice"), "Kód se ještě počítá. Zkuste to znovu.", true);
    return;
  }
  try {
    await navigator.clipboard.writeText(raw);
    window.close();
  } catch {
    flash($("#vaultNotice"), "Prohlížeč nedovolil zápis do schránky.", true);
  }
}

function drawQr(token) {
  const qr = QRCode(0, "M");
  qr.addData(toOtpAuthUri(token), "Byte");
  qr.make();
  const modules = qr.getModuleCount();
  const quietZone = 4;
  const cellSize = 6;
  const canvas = $("#qrCanvas");
  const size = (modules + quietZone * 2) * cellSize;
  canvas.width = size;
  canvas.height = size;
  const context = canvas.getContext("2d", { alpha: false });
  if (!context) throw new Error("QR kód nelze vykreslit v tomto prohlížeči.");
  context.fillStyle = "#fff";
  context.fillRect(0, 0, size, size);
  context.fillStyle = "#000";
  for (let row = 0; row < modules; row += 1) {
    for (let column = 0; column < modules; column += 1) {
      if (qr.isDark(row, column)) {
        context.fillRect((column + quietZone) * cellSize, (row + quietZone) * cellSize, cellSize, cellSize);
      }
    }
  }
}

function openQrDialog(token) {
  $("#qrTitle").textContent = `${tokenTitle(token)} · QR`;
  $("#qrError").textContent = "";
  $("#qrCanvas").classList.remove("hidden");
  try {
    drawQr(token);
  } catch (error) {
    $("#qrCanvas").classList.add("hidden");
    $("#qrError").textContent = error instanceof Error ? error.message : "QR kód nelze vytvořit.";
  }
  $("#qrDialog").showModal();
}

function syncEditFields() {
  const type = $("#editType").value;
  const needsCounter = type === "hotp";
  const needsPin = type === "motp" || type === "yandex";
  $("#counterField").classList.toggle("hidden", !needsCounter);
  $("#editCounter").required = needsCounter;
  $("#pinField").classList.toggle("hidden", !needsPin);
  $("#editPin").required = needsPin;
}

function openEditDialog(token) {
  editingToken = token;
  $("#editIssuer").value = token.issuer;
  $("#editLabel").value = token.label;
  $("#editType").value = token.type;
  $("#editSecret").value = token.secret;
  $("#editAlgorithm").value = token.algorithm;
  $("#editDigits").value = String(token.digits);
  $("#editPeriod").value = String(token.period);
  $("#editCounter").value = String(token.counter);
  $("#editPin").value = token.pin;
  $("#editError").textContent = "";
  syncEditFields();
  $("#editDialog").showModal();
  $("#editIssuer").focus();
}

function closeEditDialog() {
  if ($("#editDialog").open) $("#editDialog").close();
  editingToken = null;
}

async function saveEdit(event) {
  event.preventDefault();
  if (!session || !editingToken) return;
  try {
    const next = normalizeOtpEntry({
      id: editingToken.id,
      issuer: $("#editIssuer").value,
      label: $("#editLabel").value,
      type: $("#editType").value,
      secret: $("#editSecret").value,
      algorithm: $("#editAlgorithm").value,
      digits: $("#editDigits").value,
      period: $("#editPeriod").value,
      counter: $("#editCounter").value,
      pin: $("#editPin").value,
      icon: editingToken.icon,
    });
    const index = session.tokens.indexOf(editingToken);
    if (index < 0) throw new Error("Účet už není v odemčeném trezoru.");
    if (session.tokens.some((token) => token !== editingToken && areDuplicateEntries(next, token))) {
      throw new Error("Stejný účet už v trezoru existuje; duplicitní položka nebyla uložena.");
    }
    session.tokens[index] = next;
    const data = {
      tokens: session.tokens,
      source: session.source,
      skipped: session.skipped,
      duplicates: session.duplicates,
      iconsOmitted: session.iconsOmitted,
    };
    const unlockedAt = session.unlockedAt;
    closeEditDialog();
    await showVault(data, unlockedAt, Date.now());
    flash($("#vaultNotice"), "Účet upraven. Exportujte trezor, chcete-li změny uchovat.");
  } catch (error) {
    $("#editError").textContent = error instanceof Error ? error.message : "Změnu se nepodařilo uložit.";
  }
}

function updateExportControls() {
  const encrypted = $("#exportFormat").value === "aegis-encrypted";
  $("#exportPasswordFields").classList.toggle("hidden", !encrypted);
  if (!encrypted) {
    $("#exportPassword").value = "";
    $("#exportPasswordConfirm").value = "";
  }
  $("#exportWarning").textContent = encrypted
    ? "Aegis JSON bude zašifrován heslem; heslo se neukládá. cotp a otpauth exporty zůstávají nešifrované."
    : "Soubor nebude šifrovaný a obsahuje tajné klíče. cotp a otpauth exporty zůstávají nešifrované.";
}

async function exportVault() {
  if (!session?.tokens?.length) return;
  const format = $("#exportFormat").value;
  const encrypted = format === "aegis-encrypted";
  const exportPassword = $("#exportPassword").value;
  if (encrypted) {
    if (exportPassword.length < 8) {
      flash($("#vaultNotice"), "Heslo exportu musí mít alespoň 8 znaků.", true);
      return;
    }
    if (exportPassword !== $("#exportPasswordConfirm").value) {
      flash($("#vaultNotice"), "Potvrzení hesla exportu nesouhlasí.", true);
      return;
    }
  }
  const confirmation = encrypted
    ? "Vytvořit heslem šifrovanou zálohu Aegis? Heslo se neukládá; bez něj zálohu neodemknete."
    : "Exportovaný soubor nebude šifrovaný a bude obsahovat tajné klíče. Pokračovat?";
  if (!window.confirm(confirmation)) return;
  const button = $("#exportButton");
  button.disabled = true;
  button.textContent = "Připravuji…";
  try {
    let payload;
    let suffix;
    if (format === "aegis-encrypted") {
      payload = await toAegisEncryptedBackup(session.tokens, exportPassword);
      suffix = "aegis-encrypted";
    } else if (format === "cotp") {
      payload = toCotpBackup(session.tokens);
      suffix = "cotp";
    } else if (format === "otpauth") {
      payload = toCotpOtpUriBackup(session.tokens);
      suffix = "otpauth";
    } else {
      payload = toAegisPlainBackup(session.tokens);
      suffix = "aegis";
    }
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `otp-trezor-${suffix}-${new Date().toISOString().replace(/[:.]/g, "-")}.json`;
    link.style.display = "none";
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
    touchSession();
    flash($("#vaultNotice"), `Export ${suffix} stažen.`);
    $("#exportPassword").value = "";
    $("#exportPasswordConfirm").value = "";
  } catch (error) {
    flash($("#vaultNotice"), error instanceof Error ? error.message : "Export se nepodařilo stáhnout.", true);
  } finally {
    button.disabled = false;
    button.textContent = "Stáhnout";
  }
}

function providerKey(value) {
  return String(value || "Bez názvu").normalize("NFKC").trim().toLocaleLowerCase("cs");
}

function getProviderGroups(tokens) {
  const byKey = new Map();
  for (const token of tokens) {
    const title = token.issuer || token.label || "Bez názvu";
    const key = providerKey(title);
    if (!byKey.has(key)) byKey.set(key, { key, title, tokens: [] });
    byKey.get(key).tokens.push(token);
  }
  const order = new Map(providerOrder.map((key, index) => [key, index]));
  return [...byKey.values()].sort((first, second) => {
    const firstIndex = order.get(first.key) ?? Number.MAX_SAFE_INTEGER;
    const secondIndex = order.get(second.key) ?? Number.MAX_SAFE_INTEGER;
    return firstIndex - secondIndex || first.title.localeCompare(second.title, "cs");
  });
}

async function moveProviderGroup(groups, index, direction) {
  const nextIndex = index + direction;
  if (nextIndex < 0 || nextIndex >= groups.length) return;
  const ordered = groups.map((group) => group.key);
  [ordered[index], ordered[nextIndex]] = [ordered[nextIndex], ordered[index]];
  providerOrder = ordered;
  await chrome.storage.local.set({ [PROVIDER_ORDER_KEY]: providerOrder });
  renderTokenList();
  await refreshCodes(true);
}

function renderTokenList() {
  const groups = getProviderGroups(session?.tokens ?? []);
  tokenList.replaceChildren();
  for (const [index, group] of groups.entries()) {
    const section = document.createElement("section");
    section.className = "provider-group";
    section.setAttribute("aria-label", group.title);
    const header = document.createElement("div");
    header.className = "provider-group-heading";
    const title = document.createElement("h2");
    title.textContent = group.title;
    const controls = document.createElement("div");
    controls.className = "provider-order";
    for (const [direction, mark, label] of [[-1, "↑", "Posunout poskytovatele výš"], [1, "↓", "Posunout poskytovatele níž"]]) {
      const button = document.createElement("button");
      button.type = "button";
      button.textContent = mark;
      button.disabled = index + direction < 0 || index + direction >= groups.length;
      button.setAttribute("aria-label", `${label}: ${group.title}`);
      button.addEventListener("click", () => { void moveProviderGroup(groups, index, direction); });
      controls.append(button);
    }
    header.append(title, controls);
    const cards = document.createElement("div");
    cards.className = "provider-cards";
    cards.setAttribute("role", "list");
    for (const token of group.tokens) {
      const item = buildTokenCard(token);
      item.card._otpData = item;
      cards.append(item.card);
    }
    section.append(header, cards);
    tokenList.append(section);
  }
}

function buildTokenCard(token) {
  const card = document.createElement("article");
  card.className = "token-card";
  card.setAttribute("role", "listitem");

  const heading = document.createElement("div");
  heading.className = "token-heading";
  const provider = providerIconFor(token.issuer, token.label);
  const avatar = document.createElement("span");
  avatar.className = "provider-avatar";
  avatar.style.backgroundColor = provider.color;
  avatar.textContent = provider.mark;
  avatar.title = token.icon ? "Ikona importovaná ze zálohy" : provider.known ? "Místní ikona poskytovatele" : "Neutrální ikona";
  if (token.icon?.dataBase64) {
    const image = document.createElement("img");
    image.alt = "";
    image.src = `data:${token.icon.mimeType};base64,${token.icon.dataBase64}`;
    image.addEventListener("error", () => image.remove(), { once: true });
    avatar.append(image);
  }
  const names = document.createElement("div");
  names.className = "token-names";
  const issuer = document.createElement("strong");
  issuer.className = "token-issuer";
  issuer.textContent = tokenTitle(token);
  const label = document.createElement("span");
  label.className = "token-label";
  label.textContent = tokenSubtitle(token);
  names.append(issuer, label);
  const type = document.createElement("span");
  type.className = "type-badge";
  type.textContent = token.type.toUpperCase();
  heading.append(avatar, names, type);

  const codeRow = document.createElement("div");
  codeRow.className = "code-row";
  const codeButton = document.createElement("button");
  codeButton.className = "code-button";
  codeButton.type = "button";
  codeButton.setAttribute("aria-label", `Zkopírovat kód pro ${tokenTitle(token)} a vrátit se do prohlížeče`);
  const code = document.createElement("span");
  code.className = "otp-code";
  code.textContent = "••••••";
  const timerText = document.createElement("span");
  timerText.className = "timer-text";
  codeButton.append(code, timerText);

  const copy = document.createElement("button");
  copy.className = "copy-button";
  copy.type = "button";
  copy.textContent = "Kopírovat";
  copy.setAttribute("aria-label", `Kopírovat jednorázový kód pro ${tokenTitle(token)}`);
  copy.addEventListener("click", (event) => {
    event.stopPropagation();
    touchSession();
    void copyCodeAndReturn(code);
  });

  codeButton.addEventListener("click", (event) => {
    event.stopPropagation();
    touchSession();
    void copyCodeAndReturn(code);
  });
  codeRow.append(codeButton, copy);

  const progress = document.createElement("div");
  progress.className = "progress-track";
  const progressBar = document.createElement("span");
  progressBar.className = "progress-bar";
  progress.append(progressBar);

  const footer = document.createElement("div");
  footer.className = "token-footer";
  const meta = document.createElement("span");
  meta.className = "token-meta";
  meta.textContent = `${token.algorithm}${token.type === "hotp" ? ` · čítač ${token.counter}` : ` · ${token.period} s`}`;
  const actions = document.createElement("div");
  actions.className = "card-actions";
  const qrButton = document.createElement("button");
  qrButton.className = "qr-button";
  qrButton.type = "button";
  qrButton.textContent = "QR";
  qrButton.setAttribute("aria-label", `Zobrazit QR kód pro ${tokenTitle(token)}`);
  qrButton.addEventListener("click", (event) => {
    event.stopPropagation();
    touchSession();
    openQrDialog(token);
  });
  const editButton = document.createElement("button");
  editButton.className = "edit-button";
  editButton.type = "button";
  editButton.textContent = "Upravit";
  editButton.setAttribute("aria-label", `Upravit OTP účet ${tokenTitle(token)}`);
  editButton.addEventListener("click", (event) => {
    event.stopPropagation();
    touchSession();
    openEditDialog(token);
  });
  actions.append(qrButton, editButton);
  if (token.type === "hotp") {
    const next = document.createElement("button");
    next.className = "next-button";
    next.type = "button";
    next.textContent = "Další čítač →";
    next.addEventListener("click", async (event) => {
      event.stopPropagation();
      touchSession();
      token.counter += 1;
      await persistSession();
      await refreshCodes(true);
    });
    actions.append(next);
  }

  footer.append(meta, actions);
  card.append(heading, codeRow, progress, footer);
  return { card, code, codeButton, timerText, progressBar, token, visible: false };
}

async function refreshCodes(force = false) {
  if (!session) return;
  const query = $("#search").value.trim().toLocaleLowerCase("cs");
  const cards = [...tokenList.querySelectorAll(".token-card")];
  const now = Date.now();
  let visibleCount = 0;
  for (const element of cards) {
    const data = element._otpData;
    const token = data.token;
    const searchText = `${token.issuer} ${token.label} ${token.type}`.toLocaleLowerCase("cs");
    const matches = !query || searchText.includes(query);
    element.classList.toggle("hidden", !matches);
    data.visible = matches;
    if (!matches) continue;
    visibleCount += 1;
    try {
      const raw = await generateToken(token, now);
      const periodLeft = secondsRemaining(token, now);
      const code = data.code;
      code.dataset.raw = raw;
      const shouldHide = settings.hideCodes
        ? code.dataset.revealed !== "true"
        : code.dataset.revealed === "false";
      if (shouldHide) {
        code.classList.add("concealed");
        code.textContent = "••••••";
        data.timerText.textContent = "Kopírovat";
      } else {
        code.classList.remove("concealed");
        code.textContent = codeDisplay(raw);
        data.timerText.textContent = periodLeft === null ? "HOTP" : `${periodLeft} s`;
      }
      if (periodLeft === null) {
        data.progressBar.style.width = "100%";
        data.progressBar.classList.add("hotp-progress");
      } else {
        data.progressBar.classList.remove("hotp-progress");
        data.progressBar.style.width = `${(periodLeft / token.period) * 100}%`;
      }
      element.querySelector(".token-meta").textContent = token.type === "hotp"
        ? `${token.algorithm} · čítač ${token.counter}`
        : `${token.algorithm} · ${token.period} s`;
    } catch {
      data.code.textContent = "Chyba";
      data.timerText.textContent = "Zkontrolujte účet";
    }
  }
  for (const group of tokenList.children) {
    group.classList.toggle("hidden", !group.querySelector(".token-card:not(.hidden)"));
  }
  $("#count").textContent = `${visibleCount}/${session.tokens.length}`;
  emptyState.classList.toggle("hidden", visibleCount > 0);
}

async function showVault(data, unlockedAt = Date.now(), lastActivityAt = Date.now()) {
  session = {
    tokens: data.tokens,
    source: data.source,
    skipped: data.skipped,
    duplicates: data.duplicates ?? 0,
    iconsOmitted: data.iconsOmitted ?? 0,
    unlockedAt,
    lastActivityAt,
  };
  gate.classList.add("hidden");
  vault.classList.remove("hidden");
  $("#vaultStatus").textContent = `${data.tokens.length} účtů · ${data.source}`;
  const notices = [];
  if (data.skipped) notices.push(`Přeskočeno ${data.skipped} neplatných položek.`);
  if (data.duplicates) notices.push(`Vynecháno duplicit: ${data.duplicates}.`);
  if (data.iconsOmitted) notices.push(`Vynecháno ikon kvůli velikosti nebo chybě: ${data.iconsOmitted}.`);
  flash($("#vaultNotice"), notices.join(" "));
  updatePersistentVaultControls();
  renderTokenList();
  await persistSession();
  await refreshCodes(true);
  if (ticker) clearInterval(ticker);
  ticker = setInterval(async () => {
    if (!session) return;
    if (isExpired(session)) {
      await lockVault();
      return;
    }
    await refreshCodes();
  }, 1000);
}

function openRememberDialog() {
  if (!session?.tokens?.length) return;
  $("#rememberError").textContent = "";
  $("#rememberPassword").value = "";
  $("#rememberPasswordConfirm").value = "";
  $("#rememberDialog").showModal();
  $("#rememberPassword").focus();
}

function closeRememberDialog() {
  if ($("#rememberDialog").open) $("#rememberDialog").close();
  $("#rememberPassword").value = "";
  $("#rememberPasswordConfirm").value = "";
}

async function saveRememberedVault(event) {
  event.preventDefault();
  if (!session?.tokens?.length) return;
  const password = $("#rememberPassword").value;
  if (password.length < 8) {
    $("#rememberError").textContent = "Heslo musí mít alespoň 8 znaků.";
    return;
  }
  if (password !== $("#rememberPasswordConfirm").value) {
    $("#rememberError").textContent = "Potvrzení hesla nesouhlasí.";
    return;
  }
  const button = $("#rememberSave");
  button.disabled = true;
  button.textContent = "Šifruji…";
  try {
    const encrypted = await toAegisEncryptedBackup(session.tokens, password);
    const serialized = JSON.stringify(encrypted);
    if (serialized.length > 4_500_000) throw new Error("Šifrovaná kopie je příliš velká pro místní úložiště. Zkuste trezor bez některých ikon.");
    await chrome.storage.local.set({ [PERSISTENT_VAULT_KEY]: serialized });
    hasPersistentVault = true;
    updatePersistentVaultControls();
    closeRememberDialog();
    flash($("#vaultNotice"), "Šifrovaná kopie je uložená v tomto prohlížeči. Heslo se neukládá.");
  } catch (error) {
    $("#rememberError").textContent = error instanceof Error ? error.message : "Kopii se nepodařilo uložit.";
  } finally {
    button.disabled = false;
    button.textContent = "Uložit šifrovaně";
  }
}

async function unlockRememberedVault() {
  const result = await chrome.storage.local.get(PERSISTENT_VAULT_KEY);
  const serialized = result[PERSISTENT_VAULT_KEY];
  if (typeof serialized !== "string") {
    hasPersistentVault = false;
    updatePersistentVaultControls();
    flash(message, "Uložená kopie už v tomto prohlížeči není.", true);
    return;
  }
  const button = $("#unlockSavedButton");
  button.disabled = true;
  button.textContent = "Odemykám…";
  try {
    const imported = await importBackup(serialized, passwordInput.value);
    await showVault(imported);
    passwordInput.value = "";
  } catch (error) {
    flash(message, error instanceof Error ? error.message : "Uloženou kopii se nepodařilo odemknout.", true);
  } finally {
    button.disabled = false;
    button.textContent = "Odemknout uloženou kopii";
  }
}

async function removeRememberedVault() {
  if (!hasPersistentVault) return;
  if (!window.confirm("Odstranit šifrovanou kopii uloženou v tomto prohlížeči? Odemčený trezor zůstane otevřený.")) return;
  await chrome.storage.local.remove(PERSISTENT_VAULT_KEY);
  hasPersistentVault = false;
  updatePersistentVaultControls();
  flash(session ? $("#vaultNotice") : message, "Uložená kopie byla odstraněna.");
}

async function readSelectedBackup() {
  if (backupText.value.trim()) return backupText.value.trim();
  const file = fileInput.files?.[0];
  if (!file) throw new Error("Nejdřív vyberte záložní JSON soubor nebo vložte jeho obsah.");
  if (file.size > 50 * 1024 * 1024) throw new Error("Soubor je větší než povolených 50 MB.");
  return file.text();
}

async function openBackup() {
  const button = $("#openButton");
  message.classList.remove("error");
  button.disabled = true;
  button.textContent = "Načítám…";
  try {
    const text = await readSelectedBackup();
    const result = await importBackup(text, passwordInput.value);
    await showVault(result);
    passwordInput.value = "";
  } catch (error) {
    flash(message, error instanceof Error ? error.message : "Zálohu se nepodařilo načíst.", true);
  } finally {
    button.disabled = false;
    button.textContent = "Načíst zálohu";
  }
}

async function restoreSession() {
  const result = await chrome.storage.session.get(SESSION_KEY);
  const saved = result[SESSION_KEY];
  if (!saved?.tokens?.length) return;
  if (isExpired(saved)) {
    await chrome.storage.session.remove(SESSION_KEY);
    return;
  }
  const resumed = {
    tokens: saved.tokens,
    source: saved.source,
    skipped: saved.skipped ?? 0,
    duplicates: saved.duplicates ?? 0,
    iconsOmitted: saved.iconsOmitted ?? 0,
  };
  await showVault(resumed, saved.unlockedAt, Date.now());
}

function setupDropZone() {
  const zone = $("#dropZone");
  zone.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      fileInput.click();
    }
  });
  fileInput.addEventListener("change", () => {
    if (fileInput.files?.[0]) {
      fileLabel.textContent = fileInput.files[0].name;
      backupText.value = "";
      flash(message, "Soubor je připravený k načtení.");
    }
  });
  ["dragenter", "dragover"].forEach((name) => zone.addEventListener(name, (event) => {
    event.preventDefault();
    zone.classList.add("dragging");
  }));
  ["dragleave", "drop"].forEach((name) => zone.addEventListener(name, (event) => {
    event.preventDefault();
    zone.classList.remove("dragging");
  }));
  zone.addEventListener("drop", (event) => {
    const file = event.dataTransfer?.files?.[0];
    if (!file) return;
    const transfer = new DataTransfer();
    transfer.items.add(file);
    fileInput.files = transfer.files;
    fileLabel.textContent = file.name;
    backupText.value = "";
  });
}

function setupEvents() {
  $("#openButton").addEventListener("click", openBackup);
  passwordInput.addEventListener("keydown", (event) => { if (event.key === "Enter") void openBackup(); });
  $("#unlockSavedButton").addEventListener("click", unlockRememberedVault);
  $("#forgetSavedButton").addEventListener("click", () => void removeRememberedVault());
  backupText.addEventListener("input", () => {
    if (backupText.value.trim()) {
      fileInput.value = "";
      fileLabel.textContent = "JSON vložený do pole";
    }
  });
  $("#search").addEventListener("input", () => { touchSession(); void refreshCodes(true); });
  $("#lockButton").addEventListener("click", () => void lockVault());
  $("#lockFooter").addEventListener("click", () => void lockVault());
  $("#settingsButton").addEventListener("click", () => chrome.runtime.openOptionsPage());
  $("#exportButton").addEventListener("click", exportVault);
  $("#exportFormat").addEventListener("change", updateExportControls);
  $("#rememberVaultButton").addEventListener("click", openRememberDialog);
  $("#rememberForm").addEventListener("submit", (event) => void saveRememberedVault(event));
  $("#rememberClose").addEventListener("click", closeRememberDialog);
  $("#rememberCancel").addEventListener("click", closeRememberDialog);
  $("#rememberDialog").addEventListener("close", () => {
    $("#rememberPassword").value = "";
    $("#rememberPasswordConfirm").value = "";
  });
  $("#editForm").addEventListener("submit", (event) => void saveEdit(event));
  $("#editType").addEventListener("change", syncEditFields);
  $("#editClose").addEventListener("click", closeEditDialog);
  $("#editCancel").addEventListener("click", closeEditDialog);
  $("#editDialog").addEventListener("close", () => { editingToken = null; });
  $("#qrClose").addEventListener("click", () => $("#qrDialog").close());
  updateExportControls();
  document.addEventListener("pointerdown", () => touchSession(), { passive: true });
  document.addEventListener("keydown", () => touchSession(), { passive: true });
  setupDropZone();
}

async function start() {
  await loadSettings();
  setupEvents();
  await restoreSession();
}

void start();
