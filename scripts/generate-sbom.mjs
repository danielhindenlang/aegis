#!/usr/bin/env node
// SBOM-Generator (D6 / Lieferketten-Nachweis, Risiko R-04).
// Liest src-tauri/Cargo.lock (Rust) und package-lock.json (Frontend) und erzeugt
// eine CycloneDX-1.5-Stückliste (docs/sbom/sbom.json) plus eine lesbare Übersicht
// (docs/SBOM.md). Rein lesend, keine Netzwerkzugriffe, deterministisch.
//
// Aufruf:  node scripts/generate-sbom.mjs
// Signatur des SBOM/der Artefakte bleibt ein bewusster, separater Schritt des Betreibers.

import { readFileSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

function parseCargoLock(path) {
  if (!existsSync(path)) return [];
  const text = readFileSync(path, "utf8");
  const out = [];
  for (const block of text.split("[[package]]")) {
    const name = block.match(/^\s*name\s*=\s*"([^"]+)"/m);
    const version = block.match(/^\s*version\s*=\s*"([^"]+)"/m);
    if (name && version) out.push({ name: name[1], version: version[1], eco: "cargo" });
  }
  return out;
}

function parseNpmLock(path) {
  if (!existsSync(path)) return [];
  const data = JSON.parse(readFileSync(path, "utf8"));
  const out = [];
  const seen = new Set();
  const pkgs = data.packages || {};
  for (const [key, val] of Object.entries(pkgs)) {
    if (!key || !key.startsWith("node_modules/")) continue;
    if (!val || !val.version) continue;
    const name = key.slice(key.lastIndexOf("node_modules/") + "node_modules/".length);
    const id = `${name}@${val.version}`;
    if (seen.has(id)) continue;
    seen.add(id);
    out.push({ name, version: val.version, eco: "npm" });
  }
  return out;
}

function purl(c) {
  return c.eco === "cargo"
    ? `pkg:cargo/${c.name}@${c.version}`
    : `pkg:npm/${encodeURIComponent(c.name).replace("%40", "@")}@${c.version}`;
}

const rust = parseCargoLock(join(root, "src-tauri", "Cargo.lock"));
const npm = parseNpmLock(join(root, "package-lock.json"));
const all = [...rust, ...npm].sort((a, b) =>
  a.eco === b.eco ? a.name.localeCompare(b.name) : a.eco.localeCompare(b.eco)
);

let appVersion = "0.0.0";
try {
  const cargo = readFileSync(join(root, "src-tauri", "Cargo.toml"), "utf8");
  appVersion = (cargo.match(/^\s*version\s*=\s*"([^"]+)"/m) || [])[1] || appVersion;
} catch {}

const timestamp = new Date().toISOString();
const bom = {
  bomFormat: "CycloneDX",
  specVersion: "1.5",
  version: 1,
  metadata: {
    timestamp,
    component: {
      type: "application",
      name: "daniels-ai-workshop",
      version: appVersion,
      description: "AEGIS / Daniels AI Workshop",
    },
    tools: [{ name: "generate-sbom.mjs", vendor: "DSG-Suisse" }],
  },
  components: all.map((c) => ({
    type: "library",
    name: c.name,
    version: c.version,
    purl: purl(c),
    properties: [{ name: "ecosystem", value: c.eco }],
  })),
};

const outDir = join(root, "docs", "sbom");
mkdirSync(outDir, { recursive: true });
writeFileSync(join(outDir, "sbom.json"), JSON.stringify(bom, null, 2) + "\n");

const md = `# Software Bill of Materials (SBOM)

**Erzeugt:** ${timestamp} · **App-Version:** ${appVersion} · **Format:** CycloneDX 1.5
(\`docs/sbom/sbom.json\`)

> Lieferketten-Nachweis (D6, Risiko R-04): belegt, welche Fremdkomponenten in AEGIS
> stecken. Reproduzierbar erzeugt aus \`src-tauri/Cargo.lock\` und \`package-lock.json\`
> mit \`node scripts/generate-sbom.mjs\`. **Die Signatur** des SBOM und der Release-
> Artefakte ist ein separater Schritt des Betreibers (eigenes Zertifikat).

## Umfang

- **Rust-Abhängigkeiten (cargo):** ${rust.length}
- **Frontend-Abhängigkeiten (npm):** ${npm.length}
- **Gesamt:** ${all.length}

## Rust-Komponenten

| Komponente | Version |
|---|---|
${rust.map((c) => `| ${c.name} | ${c.version} |`).join("\n")}

## Frontend-Komponenten (npm)

| Komponente | Version |
|---|---|
${npm.map((c) => `| ${c.name} | ${c.version} |`).join("\n")}
`;

writeFileSync(join(root, "docs", "SBOM.md"), md);
console.log(`SBOM erzeugt: ${all.length} Komponenten (cargo ${rust.length}, npm ${npm.length}).`);
console.log(`→ docs/sbom/sbom.json`);
console.log(`→ docs/SBOM.md`);
