# Third-party notices

The packaged extension bundles these JavaScript dependencies:

- `scrypt-js` — MIT License. Used for Aegis password-slot key derivation.
- `js-md5` — MIT License. Used for mOTP and optional MD5-HMAC COTP entries.
- `qrcode-generator` — MIT License. Used to generate item QR codes locally in the popup.

Their full license texts are copied to `dist/licenses/` during packaging; linked attribution comments are also emitted with the bundled popup script. QR generation runs locally and does not send the otpauth URI or secret to a service. The application source and design in this project are independently written; the extension does not include code or artwork from the Aegis TOTP Viewer repository.
