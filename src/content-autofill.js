(() => {
  if (globalThis.__otpTrezorAutofillStarted) return;
  globalThis.__otpTrezorAutofillStarted = true;

  const HINT_PATTERN = /\b(?:otp|totp|mfa|2fa|one[-\s]?time|verification|verify|authentication|auth(?:entication)?|security|passcode|second[-\s]?factor|two[-\s]?factor|token)\b|ověřovac|jednorázov|zabezpečovac|autentizač|přihlašovac.{0,16}kód/i;
  let target = null;
  let accounts = [];
  let isLocked = true;
  let dismissedTarget = null;
  let lastLookupAt = 0;
  let scanTimer = null;
  let root;
  let panel;
  let status;
  let accountSelect;
  let fillButton;
  let retryButton;

  function isVisible(input) {
    if (!(input instanceof HTMLInputElement) || input.disabled || input.readOnly || input.type === "hidden") return false;
    const style = getComputedStyle(input);
    return style.display !== "none" && style.visibility !== "hidden" && input.getClientRects().length > 0;
  }

  function labelFor(input) {
    const labelText = [...(input.labels ?? [])].map((label) => label.innerText || label.textContent || "").join(" ");
    const enclosingLabel = input.closest("label")?.innerText || input.closest("label")?.textContent || "";
    const group = input.closest('[role="group"], fieldset');
    const groupLabel = group?.getAttribute("aria-label") || group?.querySelector("legend")?.textContent || "";
    return [
      input.getAttribute("autocomplete"), input.getAttribute("name"), input.id,
      input.getAttribute("placeholder"), input.getAttribute("aria-label"),
      input.getAttribute("title"), labelText, enclosingLabel, groupLabel,
    ].filter(Boolean).join(" ").toLowerCase();
  }

  function detectOtpInputs() {
    const matches = [];
    for (const input of document.querySelectorAll("input")) {
      if (!isVisible(input)) continue;
      const hints = labelFor(input);
      const autocomplete = (input.getAttribute("autocomplete") || "").toLowerCase().split(/\s+/);
      const explicitOtp = autocomplete.includes("one-time-code");
      const descriptiveOtp = HINT_PATTERN.test(hints);
      const genericCodeField = /\bcode\b|kód/i.test(hints) &&
        ((input.maxLength >= 4 && input.maxLength <= 10) ||
          ["numeric", "decimal"].includes((input.getAttribute("inputmode") || "").toLowerCase()) ||
          ["tel", "number"].includes(input.type));
      if (!explicitOtp && !descriptiveOtp && !genericCodeField) continue;
      let segments = [input];
      if (input.maxLength === 1) {
        const group = input.closest('[role="group"], fieldset') || input.form || input.parentElement?.parentElement || input.parentElement;
        const grouped = [...(group?.querySelectorAll('input[maxlength="1"]') ?? [])].filter(isVisible);
        if (grouped.length >= 4 && grouped.length <= 10) segments = grouped;
      }
      matches.push({ input, segments, score: explicitOtp ? 100 : 50 });
    }
    return matches.sort((a, b) => b.score - a.score)[0] ?? null;
  }

  function createPanel() {
    const host = document.createElement("div");
    host.id = "otp-trezor-autofill-host";
    host.style.cssText = "all:initial;position:fixed;z-index:2147483647;inset:auto 18px 18px auto;";
    root = host.attachShadow({ mode: "closed" });
    const style = document.createElement("style");
    style.textContent = `
      :host { all: initial; }
      * { box-sizing: border-box; }
      .panel { width:min(360px,calc(100vw - 28px)); padding:15px; color:#192435; background:#fff; border:1px solid #d7deea; border-radius:14px; box-shadow:0 12px 40px rgba(14,28,52,.24); font:13px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif; }
      .head { display:flex; align-items:center; justify-content:space-between; gap:10px; margin-bottom:7px; }
      strong { font-size:14px; }
      button,select { font:inherit; }
      .close { width:28px; height:28px; border:0; border-radius:7px; color:#53627a; background:#f0f3f8; cursor:pointer; font-size:18px; line-height:1; }
      .hint { margin:0 0 10px; color:#5d6a7d; font-size:12px; }
      select { width:100%; padding:9px; margin:0 0 9px; color:#192435; background:#fff; border:1px solid #cbd4e2; border-radius:8px; }
      .primary { width:100%; min-height:38px; padding:8px 10px; border:0; border-radius:8px; color:white; background:#215bd5; font-weight:700; cursor:pointer; }
      .primary:disabled { opacity:.5; cursor:not-allowed; }
      .retry { margin-left:6px; padding:0; color:#215bd5; background:none; border:0; font-weight:700; text-decoration:underline; cursor:pointer; }
      .status { min-height:17px; margin:8px 0 0; color:#26734d; font-size:11px; }
      .status.error { color:#a12e3a; }
      @media (prefers-color-scheme: dark) { .panel { color:#ecf2fa; background:#1b2431; border-color:#344151; } .hint { color:#acb8c9; } select { color:#ecf2fa; background:#1b2431; border-color:#465367; } .close { color:#d4deeb; background:#2b3748; } }
    `;
    panel = document.createElement("section");
    panel.className = "panel";
    panel.setAttribute("role", "dialog");
    panel.setAttribute("aria-label", "Vyplnění jednorázového kódu");
    panel.hidden = true;
    panel.innerHTML = `
      <div class="head"><strong>Jednorázový kód</strong><button class="close" type="button" aria-label="Zavřít">×</button></div>
      <p class="hint"></p>
      <select aria-label="Účet OTP" hidden></select>
      <button class="primary" type="button">Vyplnit kód</button>
      <p class="status" role="status" aria-live="polite"></p>
    `;
    root.append(style, panel);
    document.documentElement.append(host);
    status = panel.querySelector(".status");
    accountSelect = panel.querySelector("select");
    fillButton = panel.querySelector(".primary");
    retryButton = panel.querySelector(".retry");
    panel.querySelector(".close").addEventListener("click", () => {
      dismissedTarget = target?.input ?? null;
      panel.hidden = true;
    });
    accountSelect.addEventListener("change", () => { fillButton.disabled = !accountSelect.value; });
    fillButton.addEventListener("click", () => { void fillSelectedCode(); });
  }

  function setStatus(text, error = false) {
    status.textContent = text;
    status.classList.toggle("error", error);
  }

  function setPrompt() {
    const hint = panel.querySelector(".hint");
    if (isLocked) {
      hint.textContent = "Odemkněte OTP trezor v rozšíření a znovu zkontrolujte účet.";
      accountSelect.hidden = true;
      fillButton.hidden = true;
      setStatus("Kódy se zobrazí až po odemknutí trezoru.");
      let retry = panel.querySelector(".retry");
      if (!retry) {
        retry = document.createElement("button");
        retry.className = "retry";
        retry.type = "button";
        retry.textContent = "Zkusit znovu";
        retry.addEventListener("click", () => { lastLookupAt = 0; void lookupAccounts(); });
        panel.querySelector(".head").append(retry);
      }
      retryButton = retry;
      retry.hidden = false;
      return;
    }

    const retry = panel.querySelector(".retry");
    if (retry) retry.hidden = true;
    fillButton.hidden = false;
    if (accounts.length === 0) {
      hint.textContent = "Pro tohoto poskytovatele není v odemčeném trezoru použitelný TOTP účet.";
      accountSelect.hidden = true;
      fillButton.hidden = true;
      setStatus("HOTP kódy nejsou automatickým vyplněním podporované.");
      return;
    }
    hint.textContent = accounts.length > 1
      ? "Vyberte účet, jehož kód chcete vložit. Kód se neodešle."
      : `Vloží se kód účtu ${accounts[0].title}. Kód se neodešle.`;
    accountSelect.replaceChildren();
    if (accounts.length > 1) {
      accountSelect.hidden = false;
      const placeholder = document.createElement("option");
      placeholder.value = "";
      placeholder.textContent = "Vyberte účet…";
      accountSelect.append(placeholder);
      for (const account of accounts) {
        const option = document.createElement("option");
        option.value = account.id;
        option.textContent = account.title;
        accountSelect.append(option);
      }
      accountSelect.value = "";
      fillButton.disabled = true;
    } else {
      accountSelect.hidden = true;
      accountSelect.value = accounts[0].id;
      fillButton.disabled = false;
    }
    fillButton.textContent = "Vyplnit kód";
  }

  async function lookupAccounts() {
    if (!panel || !target) return;
    lastLookupAt = Date.now();
    try {
      const result = await chrome.runtime.sendMessage({ type: "otp-trezor:list-accounts" });
      isLocked = Boolean(result?.locked);
      accounts = Array.isArray(result?.accounts) ? result.accounts : [];
      setPrompt();
    } catch {
      isLocked = true;
      accounts = [];
      setPrompt();
      setStatus("Rozšíření právě není dostupné. Zkuste znovu.", true);
    }
  }

  function currentAccountId() {
    return accounts.length === 1 ? accounts[0].id : accountSelect.value;
  }

  function setInputValue(input, value) {
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
    if (setter) setter.call(input, value);
    else input.value = value;
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
  }

  function blockAutomaticSubmit(form) {
    if (!form) return;
    const guard = (event) => {
      if (event.target === form) {
        event.preventDefault();
        event.stopImmediatePropagation();
      }
    };
    document.addEventListener("submit", guard, true);
    setTimeout(() => document.removeEventListener("submit", guard, true), 1200);
  }

  async function fillSelectedCode() {
    if (!target || !target.input.isConnected || !isVisible(target.input)) {
      setStatus("OTP pole už není na stránce. Obnovte přihlášení.", true);
      return;
    }
    const accountId = currentAccountId();
    if (!accountId) {
      setStatus("Nejdřív vyberte účet.", true);
      return;
    }
    fillButton.disabled = true;
    fillButton.textContent = "Vkládám…";
    try {
      const result = await chrome.runtime.sendMessage({ type: "otp-trezor:get-code", accountId });
      if (!result?.ok) throw new Error(result?.error || "Kód se nepodařilo vytvořit.");
      const code = String(result.code ?? "");
      const fields = target.segments.filter((input) => input.isConnected && isVisible(input));
      blockAutomaticSubmit(target.input.form);
      if (fields.length > 1) {
        if (fields.length !== code.length) throw new Error(`Stránka očekává ${fields.length} číslic, účet vytváří kód o délce ${code.length}.`);
        fields.forEach((input, index) => setInputValue(input, code[index]));
      } else {
        const input = fields[0] ?? target.input;
        if (input.maxLength > 0 && input.maxLength < code.length) {
          throw new Error("OTP pole je kratší než kód účtu; kód nebyl zkrácen ani vložen.");
        }
        setInputValue(input, code);
      }
      target.input.focus({ preventScroll: true });
      setStatus("Kód vložen. Rozšíření samo formulář neodesílá; pokračujte ručně po krátké prodlevě.");
    } catch (error) {
      setStatus(error instanceof Error ? error.message : "Kód se nepodařilo vložit.", true);
    } finally {
      fillButton.disabled = accounts.length > 1 && !accountSelect.value;
      fillButton.textContent = "Vyplnit kód";
    }
  }

  async function scan() {
    const detected = detectOtpInputs();
    if (!detected) {
      if (target && !target.input.isConnected) {
        target = null;
        if (panel) panel.hidden = true;
      }
      return;
    }
    if (dismissedTarget === detected.input) return;
    if (!target || target.input !== detected.input) {
      target = detected;
      if (!panel) createPanel();
      panel.hidden = false;
      setStatus("");
      lastLookupAt = 0;
      await lookupAccounts();
      return;
    }
    if (Date.now() - lastLookupAt > 3000) await lookupAccounts();
  }

  function scheduleScan() {
    if (scanTimer) clearTimeout(scanTimer);
    scanTimer = setTimeout(() => { void scan(); }, 250);
  }

  void scan();
  new MutationObserver(scheduleScan).observe(document.documentElement, { subtree: true, childList: true, attributes: true, attributeFilter: ["aria-label", "autocomplete", "disabled", "hidden", "placeholder", "style", "type"] });
  setInterval(() => { void scan(); }, 2500);
})();
