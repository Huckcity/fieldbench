#!/usr/bin/env node
/**
 * Fieldbench Workbench static + contrast + CSP + HTTP verification suite.
 * Zero external dependencies — runs on plain Node 22+.
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SRC_DIR = path.join(__dirname, "src");
const DIST_DIR = path.join(__dirname, "dist");
const JS_DIR = path.join(SRC_DIR, "js");

let passed = 0;
let failed = 0;

function check(label, cond, detail = "") {
  if (cond) {
    passed += 1;
    console.log(`  PASS  ${label}${detail ? ` (${detail})` : ""}`);
  } else {
    failed += 1;
    console.error(`  FAIL  ${label}${detail ? ` — ${detail}` : ""}`);
  }
}

function hexToRgb(hex) {
  const clean = hex.replace("#", "").trim();
  const full = clean.length === 3
    ? clean.split("").map((c) => c + c).join("")
    : clean;
  return [
    parseInt(full.slice(0, 2), 16) / 255,
    parseInt(full.slice(2, 4), 16) / 255,
    parseInt(full.slice(4, 6), 16) / 255,
  ];
}

function relativeLuminance(hex) {
  const [r, g, b] = hexToRgb(hex).map((c) =>
    c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4
  );
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrastRatio(hexA, hexB) {
  const la = relativeLuminance(hexA);
  const lb = relativeLuminance(hexB);
  const hi = Math.max(la, lb);
  const lo = Math.min(la, lb);
  return (hi + 0.05) / (lo + 0.05);
}

function parseCssVars(cssText) {
  const vars = {};
  const re = /(--[a-z0-9-]+)\s*:\s*(#[0-9a-fA-F]{3,6})\b/g;
  let m;
  while ((m = re.exec(cssText)) !== null) {
    vars[m[1]] = m[2].toUpperCase();
  }
  return vars;
}

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".wasm": "application/wasm",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".d.ts": "text/plain; charset=utf-8",
};

function startStaticServer(rootDir) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const urlPath = (req.url || "/").split("?")[0];
      let rel = decodeURIComponent(urlPath).replace(/^\/+/, "");
      if (!rel) rel = "index.html";
      let full = path.resolve(rootDir, rel);
      if (!full.startsWith(path.resolve(rootDir))) {
        res.writeHead(403);
        res.end("forbidden");
        return;
      }
      if (fs.existsSync(full) && fs.statSync(full).isDirectory()) {
        full = path.join(full, "index.html");
      }
      if (!fs.existsSync(full)) {
        res.writeHead(404);
        res.end("not found");
        return;
      }
      const ext = path.extname(full);
      res.writeHead(200, { "Content-Type": MIME_TYPES[ext] || "application/octet-stream" });
      fs.createReadStream(full).pipe(res);
    });
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, port: addr.port });
    });
  });
}

async function main() {
  console.log("=== Fieldbench Web Self-Test ===");

  // 1. JS syntax checks
  const jsFiles = fs.readdirSync(JS_DIR)
    .filter((f) => f.endsWith(".js"))
    .sort()
    .map((f) => path.join(JS_DIR, f));
  const checkFiles = [path.join(__dirname, "build.mjs"), path.join(__dirname, "test_web.mjs"), ...jsFiles];
  for (const file of checkFiles) {
    try {
      execFileSync(process.execPath, ["--check", file], { stdio: "pipe" });
      check(`node --check ${path.relative(__dirname, file)}`, true);
    } catch (err) {
      check(`node --check ${path.relative(__dirname, file)}`, false, err.stderr?.toString() || err.message);
    }
  }

  // 2. Verify dist build outputs
  const expectedDist = [
    "index.html",
    "app.css",
    "og-card.png",
    "js/app.js",
    "js/wasm_bridge.js",
    "js/state.js",
    "js/bit_matrix.js",
    "js/oscilloscope.js",
    "js/view_overview.js",
    "js/view_trace.js",
    "js/view_schema.js",
    "js/view_sim.js",
    "js/view_diag.js",
    "js/view_stl.js",
    "js/view_license.js",
    "pkg/fb_wasm.js",
    "pkg/fb_wasm_bg.wasm",
    "vs-vector-canoe/index.html",
    "dbc-viewer/index.html",
    "blf-mf4-viewer/index.html",
    "can-ci-stl/index.html",
    "terms/index.html",
    "privacy/index.html",
    "refunds/index.html",
  ];
  for (const rel of expectedDist) {
    const full = path.join(DIST_DIR, rel);
    const ok = fs.existsSync(full) && fs.statSync(full).size > 0;
    check(`dist/${rel} exists`, ok);
  }

  // 3. CSS rules & WCAG 2.1 contrast audit
  const css = fs.readFileSync(path.join(SRC_DIR, "app.css"), "utf8");
  const trimmedFirstLine = css.trimStart().split("\n")[0].trim();
  check("app.css starts with [hidden] { display: none !important; }",
    trimmedFirstLine === "[hidden] { display: none !important; }",
    trimmedFirstLine);

  const vars = parseCssVars(css);
  const contrastPairs = [
    ["--ink-primary", "--chassis-bg", 4.5],
    ["--ink-primary", "--panel-bg", 4.5],
    ["--ink-primary", "--surface-bg", 4.5],
    ["--ink-primary", "--surface-elev", 4.5],
    ["--ink-muted", "--chassis-bg", 4.5],
    ["--ink-muted", "--panel-bg", 4.5],
    ["--ink-muted", "--surface-bg", 4.5],
    ["--ink-muted", "--surface-elev", 4.5],
    ["--chassis-bg", "--accent-amber", 4.5],
    ["--accent-amber", "--chassis-bg", 4.5],
    ["--accent-amber", "--panel-bg", 4.5],
    ["--accent-amber", "--surface-bg", 4.5],
    ["--signal-cyan", "--chassis-bg", 4.5],
    ["--signal-cyan", "--panel-bg", 4.5],
    ["--signal-cyan", "--surface-bg", 4.5],
    ["--signal-emerald", "--chassis-bg", 4.5],
    ["--signal-emerald", "--panel-bg", 4.5],
    ["--signal-emerald", "--surface-bg", 4.5],
    ["--signal-rose", "--chassis-bg", 4.5],
    ["--signal-rose", "--panel-bg", 4.5],
    ["--signal-rose", "--surface-bg", 4.5],
    ["--signal-violet", "--chassis-bg", 4.5],
    ["--signal-violet", "--panel-bg", 4.5],
    ["--signal-violet", "--surface-bg", 4.5],
    ["--border-strong", "--panel-bg", 3.0],
  ];

  console.log("--- WCAG 2.1 Contrast Audit ---");
  for (const [fg, bg, minRatio] of contrastPairs) {
    const a = vars[fg];
    const b = vars[bg];
    if (!a || !b) {
      check(`contrast ${fg} on ${bg}`, false, "CSS variable missing");
      continue;
    }
    const r = contrastRatio(a, b);
    check(`contrast ${fg} (${a}) on ${bg} (${b}) >= ${minRatio}:1`, r >= minRatio, `${r.toFixed(2)}:1`);
  }

  // 4. CSP & inline handler audit on HTML files (allows non-executable JSON-LD blocks only)
  check("app.css has ZERO max-width ch measure caps", !/max-width\s*:\s*[0-9.]+ch\b/i.test(css));

  const htmlFiles = [
    path.join(SRC_DIR, "index.html"),
    path.join(SRC_DIR, "vs-vector-canoe", "index.html"),
    path.join(SRC_DIR, "dbc-viewer", "index.html"),
    path.join(SRC_DIR, "blf-mf4-viewer", "index.html"),
    path.join(SRC_DIR, "can-ci-stl", "index.html"),
    path.join(SRC_DIR, "terms", "index.html"),
    path.join(SRC_DIR, "privacy", "index.html"),
    path.join(SRC_DIR, "refunds", "index.html"),
  ];
  for (const hf of htmlFiles) {
    const body = fs.readFileSync(hf, "utf8");
    const hasInlineEvent = /\son[a-z]+\s*=/i.test(body);
    const hasExecutableInlineScript = /<script(?![^>]*\bsrc=)(?![^>]*type=["']application\/ld\+json["'])/i.test(body);
    check(`CSP clean (no inline handlers/scripts) ${path.relative(SRC_DIR, hf)}`, !hasInlineEvent && !hasExecutableInlineScript);
  }

  // 5. Legal entity posture & pre-rendered SEO checks
  const indexHtml = fs.readFileSync(path.join(SRC_DIR, "index.html"), "utf8");
  const termsHtml = fs.readFileSync(path.join(SRC_DIR, "terms", "index.html"), "utf8");
  const privacyHtml = fs.readFileSync(path.join(SRC_DIR, "privacy", "index.html"), "utf8");
  check("Main index.html footer does NOT contain entity block", !indexHtml.includes("NI744090") && !indexHtml.includes("ALGD LTD"));
  check("Main index.html pre-renders H1, OG image, JSON-LD, and zero stale dev copy",
    indexHtml.includes("<h1 ") &&
    indexHtml.includes('property="og:image"') &&
    indexHtml.includes('name="twitter:card"') &&
    indexHtml.includes('"@type": "SoftwareApplication"') &&
    indexHtml.includes('"@type": "FAQPage"') &&
    !indexHtml.includes("configure Stripe payment links") &&
    !indexHtml.includes("VAT"));
  check("terms/index.html contains ALGD LTD + NI744090 + Northern Ireland",
    termsHtml.includes("ALGD LTD") && termsHtml.includes("NI744090") && termsHtml.includes("Northern Ireland"));
  check("privacy/index.html contains ALGD LTD + support@fieldbench.dev",
    privacyHtml.includes("ALGD LTD") && privacyHtml.includes("support@fieldbench.dev"));

  // 6. Local HTTP serving smoke check
  const { server, port } = await startStaticServer(DIST_DIR);
  try {
    const endpoints = [
      ["/", "text/html"],
      ["/app.css", "text/css"],
      ["/og-card.png", "image/png"],
      ["/js/app.js", "text/javascript"],
      ["/pkg/fb_wasm.js", "text/javascript"],
      ["/pkg/fb_wasm_bg.wasm", "application/wasm"],
      ["/vs-vector-canoe/", "text/html"],
      ["/dbc-viewer/", "text/html"],
      ["/blf-mf4-viewer/", "text/html"],
      ["/can-ci-stl/", "text/html"],
      ["/terms/", "text/html"],
      ["/privacy/", "text/html"],
      ["/refunds/", "text/html"],
    ];
    for (const [ep, expectedMime] of endpoints) {
      const resp = await fetch(`http://127.0.0.1:${port}${ep}`);
      const ct = resp.headers.get("content-type") || "";
      check(`HTTP GET ${ep}`, resp.status === 200 && ct.includes(expectedMime), `${resp.status} ${ct}`);
    }
  } finally {
    server.close();
  }

  console.log(`\nSummary: ${passed} passed, ${failed} failed`);
  if (failed > 0) process.exit(1);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
