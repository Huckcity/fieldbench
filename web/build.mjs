#!/usr/bin/env node
/**
 * Fieldbench Workbench zero-dependency build script (Node 22+).
 * Copies web/src/ and compiled WASM artifacts from web/pkg/ into web/dist/
 * so the app runs identically on `fieldbench serve`, static HTTP servers,
 * Tauri desktop shell (`apps/desktop/src-tauri`), and GitHub Pages.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SRC_DIR = path.join(__dirname, "src");
const PKG_DIR = path.join(__dirname, "pkg");
const DIST_DIR = path.join(__dirname, "dist");

const SKIP_NAMES = new Set([".DS_Store", ".gitignore", "Thumbs.db"]);

function ensureDir(dir) {
  fs.mkdirSync(dir, { recursive: true });
}

function copyTree(src, dst, stats) {
  ensureDir(dst);
  const entries = fs.readdirSync(src, { withFileTypes: true });
  for (const entry of entries) {
    if (SKIP_NAMES.has(entry.name)) continue;
    const from = path.join(src, entry.name);
    const to = path.join(dst, entry.name);
    if (entry.isDirectory()) {
      copyTree(from, to, stats);
    } else if (entry.isFile()) {
      fs.copyFileSync(from, to);
      const sz = fs.statSync(to).size;
      stats.files += 1;
      stats.bytes += sz;
      stats.list.push({ rel: path.relative(DIST_DIR, to), bytes: sz });
    }
  }
}

function fmtBytes(n) {
  if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${n} B`;
}

function main() {
  if (!fs.existsSync(SRC_DIR)) {
    console.error(`[build] missing source directory: ${SRC_DIR}`);
    process.exit(1);
  }
  if (!fs.existsSync(path.join(PKG_DIR, "fb_wasm.js")) || !fs.existsSync(path.join(PKG_DIR, "fb_wasm_bg.wasm"))) {
    console.error(`[build] missing compiled WASM bundle in ${PKG_DIR}`);
    console.error("        Build fb-wasm first with: wasm-pack build crates/fb-wasm --target web --out-dir ../../web/pkg");
    process.exit(1);
  }

  fs.rmSync(DIST_DIR, { recursive: true, force: true });
  ensureDir(DIST_DIR);

  const stats = { files: 0, bytes: 0, list: [] };
  copyTree(SRC_DIR, DIST_DIR, stats);
  copyTree(PKG_DIR, path.join(DIST_DIR, "pkg"), stats);

  const wasmSize = fs.statSync(path.join(DIST_DIR, "pkg", "fb_wasm_bg.wasm")).size;
  console.log(`[build] Fieldbench Workbench -> ${DIST_DIR}`);
  console.log(`[build] ${stats.files} files copied (${fmtBytes(stats.bytes)} total; WASM ${fmtBytes(wasmSize)})`);
}

main();
