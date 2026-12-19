# OTP Trezor (česky)

Neoficiální české rozšíření pro práci s jednorázovými kódy ze záloh Android aplikace Aegis Authenticator a Linuxového `cotp`, s volitelnou ruční synchronizací přes GitHub. Není oficiální součástí Aegis ani cotp.

## Funkce

- Import nešifrované i heslem šifrované zálohy Aegis JSON.
- Import nešifrovaného JSON exportu `cotp` (`version` + `elements`) a seznamu `otpauth` URI (`items`).
- Import ikon vložených v Aegis záloze; bez nich se zobrazí místní monogram známého poskytovatele nebo neutrální zkratka.
- Seskupení účtů podle poskytovatele a změna jejich pořadí tlačítky nahoru/dolů; pořadí se ukládá samostatně od tajných klíčů.
- Přesné odstranění duplicit při importu a odmítnutí duplicitní položky při úpravě. Jiné názvy účtů a rozdílné HOTP čítače se automaticky neslučují.
- Úprava údajů OTP účtu, zobrazení jeho QR kódu a export do heslem šifrovaného Aegis JSON, nešifrovaného Aegis JSON, cotp JSON nebo seznamu `otpauth` URI.
- Kliknutí na bublinu kódu jej zkopíruje do schránky a zavře popup zpět do okna prohlížeče, které jej otevřelo.
- Zobrazení TOTP/HOTP/Steam, mOTP a Yandex kódů; vyhledávání účtů; místní posun HOTP čítače.
- Přiřazení TOTP poskytovatele ke konkrétní HTTPS přihlašovací doméně; rozšíření tam rozpozná pole pro ověřovací kód. Kód vloží až po kliknutí uživatele a při více účtech nabídne výběr. Rozšíření samo formulář neodesílá a po vložení blokuje standardní událost `submit` po dobu 1,2 s; vlastní přímé odeslání nebo jiné chování skriptu webu nelze spolehlivě vyloučit.
- Nastavení češtiny, motivu, výchozího skrytí kódů a automatického zamykání.
- Odemčený trezor je dočasně uložen v `chrome.storage.session`. Volitelně lze uložit heslem šifrovanou kopii do místního `chrome.storage.local`; heslo se neukládá a po restartu prohlížeče je nutné trezor znovu odemknout.
- Ruční synchronizace přes fine-grained GitHub PAT: nahrává se pouze heslem šifrovaný Aegis JSON do jednoho soukromého repozitáře. Veřejné repozitáře rozšíření odmítne.
- Nastavení a pořadí poskytovatelů jsou v `chrome.storage.local`; pořadí neobsahuje OTP tajemství.
- Bez analytiky a vzdálených skriptů. Síť se používá pouze při ruční synchronizaci GitHubu.
- Automatické vyplnění je vypnuté, dokud v nastavení nepřiřadíte konkrétní HTTPS web poskytovateli a nepovolíte přístup jen k jeho doméně. Kódy se generují místně z odemčeného trezoru; tajný klíč se na web neposílá. OTP kód se do pole vloží až po kliknutí a web jej poté může zpracovat podle svého chování.

Pro šifrované Aegis exporty i místní uloženou kopii rozšíření používá heslové sloty Aegis (scrypt `N=32768, r=8, p=1` + AES-256-GCM). Stejným heslem se lokálně šifruje uložený PAT; sůl a nonce jsou pro každý záznam náhodné a autentizovaný kontext brání záměně účelu šifrování. Heslo se po operaci vymaže z formuláře a nikdy se neukládá. Biometrické/Android Keystore sloty bez hesla nejsou podporované. Parametry scryptu při importu jsou omezené na bezpečný rozsah, aby záloha nemohla vyčerpat paměť prohlížeče.

Úpravy jsou nejprve uloženy v odemčené relaci. Zachovat je lze exportem, volitelnou šifrovanou místní kopií nebo ruční synchronizací GitHubu. Heslem chráněn je Aegis export i synchronizovaná kopie; heslo se neukládá ani neposílá GitHubu. PAT se zadává pouze v rozšíření, v `chrome.storage.local` je uložen jen šifrovaný záznam a plaintext je po odemknutí pouze v `chrome.storage.session` do restartu prohlížeče. Nahrání přepíše vzdálený soubor novým Git commitem, takže historie soukromého repozitáře zachová i předchozí šifrované verze. Obnovení přepíše místní odemčený trezor; synchronizace není automatická a změny se neslučují. cotp JSON, `otpauth` i nešifrovaný Aegis export obsahují tajné klíče v otevřeném textu. QR kód také obsahuje tajný klíč účtu a zobrazuje se výhradně místně v popupu.

## Nastavení GitHub synchronizace

1. Ve svém GitHub účtu otevřete [vytvoření fine-grained personal access tokenu](https://github.com/settings/personal-access-tokens/new). Rozšíření token nevytváří ani za uživatele neschvaluje.
2. Nastavte **Resource owner** na `PhateValleyman`, **Only select repositories** na jediný repozitář `otp-trezor-vault` a v Repository permissions vyberte **Contents: Read and write**. GitHub přidává potřebné **Metadata: read-only** automaticky. Nastavte si expiraci podle potřeby; po vypršení vytvořte nový token.
3. V **Nastavení → Synchronizace přes GitHub** vložte PAT přímo do rozšíření. Zadejte stejné heslo, kterým odemykáte trezor / zálohu. Token se uloží pouze šifrovaně; po restartu prohlížeče zadejte heslo a zvolte **Odemknout uložený PAT**. Pro odpojení aktuální relace použijte **Odpojit relaci**; **Zapomenout uložený PAT** odstraní místní šifrovanou kopii, ale token neodvolá v GitHubu.
4. Pro nahrání zadejte heslo trezoru a potvrďte ho. Pro obnovu použijte stejné heslo. Záloha se posílá jen do pevného cíle `PhateValleyman/otp-trezor-vault`.

PAT není uložen v otevřeném textu: trvalé místní úložiště obsahuje pouze šifrovaný záznam a po odemknutí je token v paměťové relaci až do restartu prohlížeče nebo odpojení. Do GitHubu se posílá pouze šifrovaný soubor `otp-trezor-vault.aegis.json`. I šifrovaná záloha v historii je citlivá: použijte silné heslo a počítejte s tím, že starší verze zůstávají v historii repozitáře.

## Nabízení OTP na přihlášení

Odemkněte trezor a v **Nastavení → Nabízení OTP na přihlášení** vyberte poskytovatele a zadejte jeho přihlašovací HTTPS adresu. Přístup se žádá pouze pro zadanou doménu. Po potvrzení se na této stránce objeví výzva, když rozšíření rozpozná pole pro ověřovací kód. Kliknutí na **Vyplnit kód** vloží aktuální časový kód; pokud má poskytovatel více TOTP účtů, nejdřív vyberte správný. Rozšíření samo nevolá odeslání formuláře a po vložení na 1,2 s zachytí a zruší běžnou událost `submit`. Přímé volání `form.submit()` (které tuto událost obchází) ani vlastní síťové akce webu nelze spolehlivě zastavit. HOTP účty se pro tuto funkci nepoužívají.

## Instalace v Chrome / Chromium

1. Spusťte `npm ci` a `npm run build`.
2. Otevřete `chrome://extensions` a zapněte **Režim pro vývojáře**.
3. Zvolte **Načíst rozbalené** a vyberte složku `dist/`.
4. Připněte ikonu rozšíření na lištu. V Aegis exportujte JSON zálohu; v cotp použijte `cotp export` nebo `cotp export --otp-uri`.

## Vývoj a testy

```sh
npm ci
npm test
npm run build
```

Vytvořený `dist/` je rozbalitelné rozšíření; lze jej zazipovat pro ruční předání. Exportní soubory i QR kódy obsahují tajné klíče — zacházejte s nimi jako s heslem.

## Formáty a zdroje

- Aegis Vault JSON a šifrování: https://github.com/beemdevelopment/Aegis/blob/master/docs/vault.md
- Formát balíčků ikon Aegis: https://github.com/beemdevelopment/Aegis/blob/master/docs/iconpacks.md
- Aegis Authenticator: https://github.com/beemdevelopment/Aegis
- cotp import/export: https://github.com/replydev/cotp
- GitHub fine-grained personal access tokens: https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens
- GitHub REST Contents API: https://docs.github.com/en/rest/repos/contents
- GitHub repozitáře a soukromí: https://docs.github.com/en/repositories/creating-and-managing-repositories/about-repositories
- Projekt, jehož funkční rozsah sloužil jako referenční rozšíření (kód ani grafika nejsou přebrány): https://github.com/etng/aegis-totp-viewer

`cotp` importuje Aegis JSON, takže stejný Aegis export lze otevřít v tomto rozšíření i v `cotp`. Rozšíření umí také přímo načíst JSON vytvořený `cotp export`. Nativní šifrovaný soubor databáze `cotp` (`~/.cotp/db.cotp`) není přímo dešifrován; nejprve v `cotp` vytvořte export JSON. Vstupní položky s nepodporovaným nebo chybným formátem se započtou mezi přeskočené položky.
