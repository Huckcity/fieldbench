# Fieldbench Growth, Design & Conversion Roundtable

**Date:** 2026-12-02  
**Target:** `https://fieldbench.dev/` (`Huckcity/fieldbench`)  
**Mode:** Single-Product Deep Dive (5 parallel specialist seats + Chair adjudication + Bucket 1 implementation + headless Chromium verification)

---

## Conversion & Growth Scorecard (Before → After)

| Axis | Before | After | Key Changes Shipped |
|---|---:|---:|---|
| **Search & Click Magnet** | 3 / 10 | **8.5 / 10** | Pre-rendered full landing HTML (`<h1>`, copy, comparison, pricing, FAQ) in `index.html` at 0 ms before 2.28 MiB WASM loads; rewritten SERP `<title>` (55c) & `<meta description>` (151c); bespoke 1200×630 `og-card.png` + `twitter:card=summary_large_image`; `SoftwareApplication` + `FAQPage` JSON-LD; 4 dedicated high-intent landing pages (`/vs-vector-canoe/`, `/dbc-viewer/`, `/blf-mf4-viewer/`, `/can-ci-stl/`) added to `sitemap.xml` & footer; removed split GitHub Pages link from `README.md` and embedded `docs/assets/workbench-preview.png`. |
| **First-5s Hook & Positioning** | 6 / 10 | **8.5 / 10** | Replaced `RUST + WEBASSEMBLY` kicker with `100% LOCAL · ZERO UPLOAD` + cross-platform CLI clarity; unified USD anchors (`$15,000` dongle, `$5,500–$38,000/seat/yr` Vector CANoe, `$650–$1,790` PEAK PCAN-Explorer 7); cut wrapping 4th hero button (`64 KB UDS Flash Demo`); translated Scoreboard from CI internals into buyer proof (`10.4M frames/s`, `100% Oracle Match`, `12 ms / 15 Rules`, `240,000 Inputs · 0 Crashes`) with live GitHub links; added honest **Hardware Adapters** row (SocketCAN/SLCAN/UDP-TCP bridge + explicit XL-API/PCAN-Basic boundary); cut `"0 unverified marketing claims"`. |
| **Visual Trust & Craft** | 7 / 10 | **9 / 10** | Deleted duplicate top-bar amber `Overview & Pricing` CTA; shrank 380px mobile header from ~190px to 94px (`position: static`, compact single top row, 44px tab/CTA tap targets, 0px overflow across all 8 routes); upgraded Bit-Occupancy Matrix to CANdb++/Saleae-style merged `<td colspan="N">` spans with full readable signal names (`PackVoltage · 16b LE`); widened inline Trace Bit Matrix column to `396px` + `min-width: 0` (eliminated `b0`/LSB clipping); unioned overlapping STL scope violation intervals into one crisp single-pass translucent rose band + CH1 cyan Y-axis scale + per-chip min..max ranges; highlighted Fieldbench comparison column; moved dismissible toasts to top-center (`top: 8px`). |
| **Product-Led Proof** | 5.5 / 10 | **8.5 / 10** | Surfaced direct `pip install fieldbench-sdk`, `npm i fieldbench-sdk`, GitHub v0.2.1 CLI Releases, `./bench/scoreboard`, and CANoe Migration Guide links right in the hero and scoreboard; added zero-upload browser WASM privacy paragraph directly to `fb-hub` `/privacy` (preserving all settled ALGD LTD clauses); deep-linked all 4 SEO pages straight into matching WASM tabs (`/?tab=schema|trace|sim|stl`). |
| **Path-to-Buy Friction** | 4 / 10 | **8 / 10** | Purged stale `"configure Stripe payment links on fb-hub"` text from `#license-modal` and added direct live Stripe Buy links + contextual upgrade reason banner; added honest contextual PLG gating & badges on Pro binary `BLF`/`MF4` exports + >100k trace notice and Team `JUnit XML`/`SARIF 2.1`/`Standalone HTML` reports while keeping interactive exploration, ASC/CSV/LOG/PCAPNG, and Markdown free; added 3-column Pre-Buy Trust Bar (test real files locally first, 14-day full refund, offline Ed25519 air-gap key, automatic Stripe receipt & business invoice + Billing Portal); upgraded `/claim` with human-readable UTC date (`VALID UNTIL YYYY-MM-DD UTC`), 1-click local `/#activate=...` browser activation (URL hash never sent to server), CLI release link, and Billing Portal link. |
| **Total** | **25.5 / 50** | **42.5 / 50** | **+17.0 points** — all safe on-site fixes shipped, verified in headless Chromium, and deployed live. |

---

## Key Chair Adjudications

1. **Free Evaluator vs. Paid Commercial Deliverables:** Kept 100% of browser interactive evaluation, EV-600 twin, DBC/ARXML/BLF/MF4 viewing, ASC/CSV/LOG/PCAPNG export, and Markdown STL summary free (maximizing trust, backlinks, and HN/Reddit virality), while placing clear `Pro`/`Team` contextual gates on binary `BLF`/`MF4` export and `JUnit XML`/`SARIF 2.1`/`Standalone HTML` CI artifacts — removing the contradiction with Tab 7's entitlement matrix.
2. **Pre-Rendered Landing vs. WASM Speed:** Kept the 2.28 MiB WASM engine while moving all semantic landing HTML (`<h1>`, value prop, scoreboard, comparison, pricing, FAQ) directly into `web/src/index.html` and hydrating only the live canvases/telemetry in `view_overview.js`. Crawlers and slow connections see complete content at 0 ms with zero layout flash.
3. **EUR vs. USD Procurement Anchoring:** Standardized hero, comparison table, and pricing cards to USD (`$15,000` dongle / `$5,500–$38,000/seat/yr` Vector CANoe / `$490/yr` Pro).
4. **ALGD LTD Legal Posture Preserved:** Retained every settled entity, jurisdiction, retention, liability, and refund clause verbatim on `/terms`, `/privacy`, and `/refunds`, kept the entity block out of the main footer, and avoided any VAT wording.

---

## Bucket 3 — Pending Commercial & External Approvals (For Adam)

1. **Pro Perpetual Pricing Spread & Solo-CI Access (Stripe Live Change):** Currently Pro Annual is `$490/yr` vs Pro Perpetual `$590` (1.2× annual, cannibalizing renewals and leaving update scope ambiguous), and JUnit/SARIF CI reports sit in 5-seat Team (`$1,990/yr`). Recommendation: either adjust Pro Perpetual to `$1,290` (or retire perpetual) and allow 1-seat CLI JUnit/SARIF in Pro while reserving Team (`$1,990/yr`) for 5 seats + Hosted Team Trace Hub + regression diffing.
2. **Google Search Console Verification:** Verify `sc-domain:fieldbench.dev` in GSC (DNS TXT via Cloudflare) and submit `https://fieldbench.dev/sitemap.xml`.
3. **VS Code Marketplace Publishing:** Package and publish `editors/vscode/` (`.vsix`) to capture high-intent VS Code DBC/BLF/MF4 viewer searches.
4. **Outbound Distribution (Ready in `docs/LAUNCH-KIT.md`):** Approve posting Show HN, `r/embedded`, `r/automotiveengineering`, and ROS Discourse / Embedded Rust threads.
