import { build } from "esbuild";
import { cp, mkdir } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import path from "node:path";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const outputName = process.env.OTP_TREZOR_OUT_DIR ?? "dist";
const out = path.resolve(root, outputName);
if (!out.startsWith(`${root}${path.sep}`)) throw new Error("Build output must stay inside the project directory.");
await mkdir(path.join(out, "icons"), { recursive: true });
for (const file of ["manifest.json", "popup.html", "options.html", "styles.css", "LICENSE", "THIRD-PARTY-NOTICES.md"]) {
  await cp(path.join(root, file), path.join(out, file));
}
await cp(path.join(root, "assets/icons"), path.join(out, "icons"), { recursive: true });
await mkdir(path.join(out, "licenses"), { recursive: true });
await cp(path.join(root, "node_modules/scrypt-js/LICENSE.txt"), path.join(out, "licenses/scrypt-js-MIT.txt"));
await cp(path.join(root, "node_modules/js-md5/LICENSE.txt"), path.join(out, "licenses/js-md5-MIT.txt"));
await cp(path.join(root, "licenses/qrcode-generator-MIT.txt"), path.join(out, "licenses/qrcode-generator-MIT.txt"));
await build({
  entryPoints: {
    "popup": path.join(root, "src/popup.js"),
    "options": path.join(root, "src/options.js"),
    "service-worker": path.join(root, "src/service-worker.js"),
    "content-autofill": path.join(root, "src/content-autofill.js"),
  },
  outdir: out,
  bundle: true,
  format: "iife",
  platform: "browser",
  target: "chrome102",
  sourcemap: false,
  minify: true,
  legalComments: "linked",
});
console.log(`Built unpacked extension in ${out}`);
