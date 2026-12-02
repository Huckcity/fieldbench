# Fieldbench Workbench Web App (`web/`)

Zero-dependency, ES Module industrial instrument Workbench powered by the compiled Rust WebAssembly engine (`crates/fb-wasm` -> `web/pkg/fb_wasm.js` + `fb_wasm_bg.wasm`).

## Structure

- `web/src/index.html` — 7-view Workbench shell + continuous Instrument Bus Strip
- `web/src/app.css` — Industrial test-bench chassis styling (WCAG AA+ contrast audited)
- `web/src/js/` — Modular ES modules (`wasm_bridge.js`, `state.js`, `bit_matrix.js`, `oscilloscope.js`, `view_*.js`, `app.js`)
- `web/src/{terms,privacy,refunds}/index.html` — Static legal pages for standalone / GitHub Pages hosting
- `web/build.mjs` — Assembles self-contained `web/dist/` from `web/src/` + `web/pkg/`
- `web/test_web.mjs` — Syntax check, CSP/XSS static audit, WCAG contrast calculator, and local HTTP smoke check

## Commands

```bash
# 1. Build web/dist/ (requires web/pkg/ from wasm-pack / wasm-bindgen)
node web/build.mjs

# 2. Run static syntax, contrast, CSP, and HTTP serving checks
node web/test_web.mjs

# 3. Serve locally (or run via `fieldbench serve`)
python3 -m http.server 8080 --directory web/dist
```

Note: `web/pkg/` and `web/dist/` are build artifacts excluded from Git via `.gitignore`.
