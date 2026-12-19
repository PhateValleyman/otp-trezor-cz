# Technické podklady

## Aegis Vault

Oficiální formát: https://github.com/beemdevelopment/Aegis/blob/master/docs/vault.md

- Záloha má vnější JSON `{version, header, db}`; `db` je při šifrování Base64 ciphertext.
- Šifrování obsahu používá AES-256-GCM. Heslový slot používá scrypt s parametry `N=32768`, `r=8`, `p=1` a náhodnou 256bitovou solí. Obsahuje unikátní UUID v4, zašifrovaný master key, nonce a autentizační tag.
- Ikona položky je v Aegis JSON v polích `icon`, `icon_mime`, `icon_hash`; `icon` je Base64 JPEG, `icon_hash` je SHA-256.
- Aegis stanovuje aktuální formát trezoru verze 1 a obsah DB verze 3.

## cotp

Oficiální projekt a dokumentace: https://github.com/replydev/cotp

- Vlastní databáze cotp je šifrovaná XChaCha20-Poly1305 a klíč se odvozuje pomocí Argon2id.
- cotp umí importovat také heslem šifrované zálohy Aegis, které používají AES-GCM.
- Heslem šifrovaný výstup proto lze poskytnout jako Aegis JSON; běžné cotp JSON a seznam `otpauth` URI jsou samostatné nešifrované formáty.

## GitHub fine-grained PAT

Oficiální dokumentace k vytváření a správě tokenů: https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens

- Vlastník vytváří token ve svém GitHub účtu. Pro tento build je určen resource owner `PhateValleyman`, volba **Only select repositories** a jediný vybraný repozitář `otp-trezor-vault`.
- Požadované Repository permission je **Contents: Read and write**. GitHub přidává **Metadata: read-only** automaticky. Rozšíření před zápisem ověřuje, že cílový repozitář je soukromý.
- Expiraci tokenu určuje vlastník při jeho vytvoření a může ji omezovat také GitHub organizace. Po expiraci nebo odvolání je nutné vložit nový PAT do nastavení rozšíření.
- PAT se zadává pouze v rozšíření. Rozšíření jej neukládá do nastavení ani zdrojového kódu: `chrome.storage.local` obsahuje šifrovaný obal s náhodnou 32B solí, 12B nonce, parametry scrypt `N=32768, r=8, p=1` a AES-256-GCM ciphertext. Klíč se odvozuje z hesla trezoru; šifrování používá autentizovaný kontext vázaný na účel PAT.
- Po odemknutí je plaintext PAT v `chrome.storage.session` pouze do restartu prohlížeče nebo do odpojení. Při načtení nové verze se odstraní i starý klíč OAuth session `otpTrezorGithubSession`.
- Rozšíření neprovádí Device Flow, neotevírá OAuth přihlášení a PAT nevytváří ani neautorizuje za uživatele. GitHub API se volá pouze při ručním uploadu nebo downloadu.

## GitHub REST Contents API

Oficiální dokumentace: https://docs.github.com/en/rest/repos/contents

- `GET /repos/{owner}/{repo}/contents/{path}` čte soubor; `PUT` vytvoří nebo aktualizuje Base64-enkódovaný soubor.
- Pro fine-grained PAT vyžaduje čtení obsahu oprávnění Contents read; zápis `PUT` vyžaduje Contents write. Implementace používá požadované **Contents: Read and write** a výchozí read-only Metadata.
- Při aktualizaci existujícího souboru je nutné poslat jeho aktuální `sha`; implementace proto nejprve čte metadata a pak provede sekvenční `PUT`.
- Každý úspěšný `PUT` vytváří commit, a proto předchozí zašifrované verze zůstávají v historii.
- Contents API standardně vrací soubor v Base64; při větších souborech může vyžadovat raw media type. Implementace omezuje zálohu na 20 MiB a umí přejít na raw odpověď.

## Soukromí GitHub úložišť

- GitHub uvádí, že soukromé repozitáře jsou přístupné jen vlastníkovi, výslovně pozvaným spolupracovníkům a případným oprávněným členům organizace: https://docs.github.com/en/repositories/creating-and-managing-repositories/about-repositories
- Secret gist není soukromý: kdokoliv s URL jej může zobrazit; pro citlivou zálohu je vhodný soukromý repozitář: https://docs.github.com/en/get-started/writing-on-github/editing-and-sharing-content-with-gists/creating-gists

## Původní Google Drive prototyp

- Složka `appDataFolder` je skrytá oblast dostupná jen aplikaci, která ji vytvořila; Google uvádí, že po odebrání aplikace z účtu může být odstraněna: https://developers.google.com/workspace/drive/api/guides/appdata
- `https://www.googleapis.com/auth/drive.appdata` je doporučený ne-senzitivní scope s úzkým přístupem pouze k datům aplikace: https://developers.google.com/workspace/drive/api/guides/api-specific-auth
- Chrome Identity API získává OAuth access tokeny podle client ID v manifestu: https://developer.chrome.com/docs/extensions/reference/api/identity
- Tato Google varianta byla nahrazena GitHub synchronizací a není zapojena do nového buildu.
