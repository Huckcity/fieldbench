# Fieldbench Status

**Current Milestone:** M2 Live Launch + Growth Roundtable Polish Shipped (`v0.2.1` — LIVE at `https://fieldbench.dev` with Pre-Rendered SEO Landing, 4 Intent Pages, 1200×630 OG Card, Contextual Pro/Team Gates, Live Stripe Billing, Production Ed25519 Keys, Hosted Fly.io Team Hub)
**Last Updated:** 2026-12-02

## Live Production Infrastructure
- **Domain:** `https://fieldbench.dev` (Cloudflare Registrar, zone `82e3f147f412246129ce9acb1e1dc19e`, auto-renew on, renews `2027-12-02`; `www.fieldbench.dev` 301 → apex; Cloudflare Email Routing `support@fieldbench.dev` & `hello@fieldbench.dev` active; TLS strict + Let's Encrypt RSA/ECDSA + HSTS on IPv4 & IPv6)
- **Hosted Hub (`fb-hub`):** Fly.io app `fieldbench-hub` (region `lhr`, `shared-cpu-1x / 512mb`, encrypted persistent SQLite volume `fb_hub_data` `vol_v8e58y0mjy2z7x1v` mounted at `/data`)
- **Production Ed25519 Verifying Key (public):** `pJPt4_mv3p6axZPw49dyn9rl6atrlF3TfQHSJ51gJX8` (private signing seed stored only in encrypted `secrets` as `FIELDBENCH_LICENCE_SIGNING_KEY` and Fly secret `FIELDBENCH_SIGNING_KEY_B64`)
- **Live Stripe Objects (ALGD shared `acct_1UKO7rISCz7PyaP9`):**
  - Pro Annual ($490/yr): `prod_VjX8675SNcrs0h` / `price_1Ui44TISCz7PyaP9PUZTPnUY` / `plink_1Ui44UISCz7PyaP9QRxxA7BQ` (`https://buy.stripe.com/fZueVeaJSc3L93X5PT9fW0P`)
  - Pro Perpetual ($1,290 one-time): `prod_VjX8MA8cZJt84G` / `price_1UiB4gISCz7PyaP9vC8Z90gk` / `plink_1UiB4hISCz7PyaP9Xd2MrNt2` (`https://buy.stripe.com/9B65kE9FOffXcg9dil9fW0W`) — old `$590` price/link archived & deactivated
  - Team Annual ($1,990/yr, 5 seats): `prod_VjX89mttr4rRrQ` / `price_1Ui44WISCz7PyaP9EYG8e7Or` / `plink_1Ui44XISCz7PyaP9Neordnbz` (`https://buy.stripe.com/4gMfZi05e7Nv7ZTgux9fW0R`)
  - Site / Enterprise Annual ($6,900/yr): `prod_VjX8uMzD1XC7NM` / `price_1Ui44YISCz7PyaP92Q8TD6xH` / `plink_1Ui44YISCz7PyaP91xWUkkgM` (`https://buy.stripe.com/6oU6oI8BKffX6VPdil9fW0S`)
  - Live Webhook Endpoint: `we_1Ui44ZISCz7PyaP9GDloaAq9` → `https://fieldbench.dev/api/v1/billing/webhook` (secret stored only in `secrets` as `FIELDBENCH_STRIPE_WEBHOOK_SECRET` and Fly secret `STRIPE_WEBHOOK_SECRET`)
  - Customer Portal: `https://billing.stripe.com/p/login/3cI3cwcS0c3Lbc5ceh9fW00`

## Verified Scoreboard (All Green on `main`)
- **Production LOC:** `67,136+` (Rust: `57,591+`, Web/SDK: `9,545+`; Rust test/judge LOC: `21,571+`)
- **Automated Test Suite:** **825 passed, 0 failed** (`714` Cargo + `74` Web/WCAG/CSP + `22` Python SDK + `15` TypeScript SDK), `0` clippy warnings (`-D warnings`)
- **Differential & Mathematical Oracles:** `cantools 45.3.0` (7,859 assertions, 100% parity), `crccheck`/`cantools`/`python-can`/`asammdf` (967 checks), STL O(N) vs O(N²) oracle (550 formulas / 39,543 pts, 0 mismatches), 240,000-input multi-parser release fuzz (0 panics)
- **Release Throughput:** `10.41M frames/s` decode · `821× real-time` EV-600 twin · `7.99M f/s` BLF read · `25.68M f/s` MF4 write · `14 ms` 15-rule STL suite over 60 s

## Resume Instructions (Next Session — M3)
1. Read `docs/CHARTER.md` and `docs/STATUS.md`, run `python3 bench/scoreboard`.
2. M3 engineering backlog: native Linux `AF_CAN` live socket binding inside `fb-live`, FlexRay/SOME-IP-SD ARXML communication matrices, signed Tauri desktop releases. (Completed in M2+: `sc-domain:fieldbench.dev` verified in GSC + sitemap submitted; VS Code extension `fieldbench.fieldbench` `0.2.1` published to VS Code Marketplace with DNS-verified publisher `fieldbench`.)

## Community & Directory Listings (2026-12-02)

- `iDoka/awesome-canbus` PR #82 (open): https://github.com/iDoka/awesome-canbus/pull/82
