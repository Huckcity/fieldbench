# Fieldbench Security Architecture

Fieldbench handles proprietary automotive vehicle networks (DBC/ARXML), firmware binaries flashed via UDS, multi-tenant team trace archives (`fb-hub`), and offline cryptographic license keys (`fb-license`). This document defines the threat model, cryptographic controls, parser hardening, and operational safeguards.

---

## 1. Threat Model

Fieldbench assumes four concrete adversarial surfaces:

1. **Untrusted input files:** Supplier-supplied `.dbc`, `.arxml`, `.blf`, `.mf4`, `.pcapng`, `.fbt`, `.fbs`, and `.can` files may be malformed, deeply nested, or crafted to trigger out-of-bounds reads, decompression bombs, stack overflow, or CPU exhaustion.
2. **Untrusted bus scripts:** Third-party `.fbs` or transpiled `.can` scripts run inside the desktop app, Browser WASM, or CI pipelines and must never escape the VM to touch the host filesystem, environment variables, or network.
3. **Multi-tenant Team Trace Hub (`fb-hub`):** Different organizations and projects share a hosted Hub deployment; cross-tenant read/write escalation, forged share links, SQL injection, or oversized trace uploads must be blocked by construction.
4. **Billing & licensing integrity:** Forged or expired license keys must fail closed offline, and live production Stripe keys must never be accepted in test/dev environments or leaked into logs.

---

## 2. Offline Ed25519 License Cryptography (`fb-license`)

Fieldbench Pro, Team, and Site licenses use **Ed25519 (RFC 8032)** asymmetric signatures:

- **Offline verification:** The release binaries and WASM bundle embed only the **32-byte Ed25519 public verifying key**. The signing private key never leaves the isolated license-issuing environment.
- **Canonical token format:** `FB1.<base64url(claims_json)>.<base64url(ed25519_sig)>` where `claims_json` carries `key_id`, `tier`, `email`, `org`, `seats`, `issued_at`, and optional `expires_at` (`fb_core::LicenseClaims`).
- **Fail-closed verification:**
  - Any single-bit mutation in claims or signature fails signature verification immediately.
  - Expired keys (`expires_at <= now_epoch_s`) are rejected and fall back strictly to `LicenseTier::Free`.
  - Feature gates are evaluated monotonically via `LicenseTier::includes(feature)` — `Free` never unlocks paid features, and malformed/missing keys never grant fallback privileges.
  - Zero telemetry or license phone-home network calls are made during CLI or Workbench verification.

---

## 3. Stripe Live-Key Guard & Billing Hygiene

To make accidental real-money charges impossible during development, CI testing, or sandbox runs, `fb-license` enforces a hard key-family guard at the crate boundary:

```rust
pub fn is_live_stripe_key(key: &str) -> bool {
    let k = key.trim();
    k.starts_with("sk_live_")
        || k.starts_with("rk_live_")
        || k.starts_with("pk_live_")
        || k.starts_with("sk_org_live_")
}
```

- **Sandbox / dev mode rejection:** Any non-live Hub or test harness refuses to start if `is_live_stripe_key` returns `true` for configured Stripe credentials.
- **Webhook authenticity:** Incoming Stripe webhook events (`checkout.session.completed`, `customer.subscription.deleted`) verify the `Stripe-Signature` HMAC-SHA256 header and timestamp tolerance before minting or revoking Hub entitlements.
- **Fulfillment rule:** Entitlements and Ed25519 keys are minted only on verified `payment_status == "paid"` / active subscription states, and subscription cancellation immediately revokes Team Hub session access.
- **Zero secret logging:** API keys, webhook secrets, bearer tokens, and password hashes are redacted from structured logs and never embedded in error responses.

---

## 4. Team Trace Hub (`fb-hub`) Multi-Tenant Isolation

When running `fieldbench serve`:

- **Tenant scoping:** Every project, schema, trace, assertion run, and share record is bound to an owning `org_id` / `user_id`. All database reads and mutations require an authenticated principal and include explicit tenant ownership predicates (`WHERE id = ? AND org_id = ?`) using parameterized SQLite queries (zero string-interpolated SQL).
- **Authentication & password storage:** User passwords are stored using salted, memory-hard hashing (never plaintext or bare SHA-256). Session tokens are high-entropy signed/random bearer tokens sent via `Authorization: Bearer <token>`.
- **Share permalink scoping:** Read-only share tokens (`/api/v1/shares/:token`) resolve strictly to the single pinned trace or assertion report resource they were minted for; they cannot enumerate parent projects, upload artifacts, or access sibling traces.
- **Upload & resource caps:** HTTP request body limits and decompression bounds prevent memory exhaustion from crafted `.blf` or `.mf4` zlib streams.
- **Desktop & Web CSP:** The Tauri v2 desktop shell (`apps/desktop/src-tauri/tauri.conf.json`) enforces a strict Content Security Policy restricting scripts to `'self'` and `'wasm-unsafe-eval'`, disallowing arbitrary remote script origins and restricting local bridge calls to loopback `127.0.0.1` / `localhost`.

---

## 5. Parser Fuzzing & Execution Sandboxing

### 5.1 Memory Safety & Parser Hardening

- **Pure safe Rust parsers:** All schema parsers (`dbc`, `kcd`, `sym`, `arxml`, `ldf`, `odx`), binary log codecs (`blf`, `mf4`, `asc`, `trc`, `pcapng`, `candump`), UDS/OBD-II/XCP PDU codecs, and the STL/FBS/CAPL parsers are written in memory-safe Rust with explicit bounds checks before slice indexing.
- **Hard complexity caps:**
  - STL parser (`fb-assert`): `MAX_PARSE_DEPTH = 64` prevents stack overflow on deeply nested parentheses/operators; `EvalOptions::max_grid_points = 1_000_000` caps uniform resampling memory.
  - Binary log readers (`fb-codec`): validate declared chunk/container lengths against remaining input bytes and cap zlib inflation buffers before allocation.
- **Continuous corpus fuzzing:**
  - `fb-diag`: 1,000-corpus malformed UDS/ISO-TP PDU fuzz suite — 0 panics.
  - `fb-assert`: 1,500-corpus malformed STL & `.fbt` fuzz suite — 0 panics.
  - `fb-schema` & `fb-codec`: malformed DBC/ARXML/BLF/MF4/PCAPNG regression tests — 0 panics.

### 5.2 Deterministic Script VM Sandbox (`fbs`)

`fb-sim::FbsRuntime` executes `.fbs` and transpiled CAPL scripts inside a closed stack bytecode VM:

- **No ambient capabilities:** The VM exposes only bus signal/frame buffers, deterministic virtual timers, pure math, and in-memory log/assertion capture. There are no filesystem, socket, subprocess, clock-wall-time, or FFI primitives.
- **Strict fuel & resource limits:** Every event handler is bounded by `max_steps_per_event = 200_000` instructions (terminating infinite loops cleanly with `FbError::Simulation`), `max_call_depth = 64`, `max_tx_per_event = 256` frames, and `max_logs = 10_000`.
- **No Win32 DLL loading:** Vector CAPL `#pragma library("*.dll")` directives are rejected with warnings and never dynamically loaded.

---

## 6. Operational Recommendations for HIL & Bench Deployments

1. **Isolate live CAN bridges:** When running `fieldbench serve` with a live SocketCAN adapter, bind strictly to loopback (`--bind 127.0.0.1:8787`) unless placed behind TLS + authenticated reverse proxy; never expose raw CAN Tx endpoints to untrusted networks.
2. **Least-privilege Linux SocketCAN:** Configure `can0` bitrates out-of-band (`ip link set`) and run `fieldbench` as an unprivileged user without `CAP_NET_ADMIN` whenever only frame Rx/Tx is needed.
3. **Separate test and live billing environments:** Keep Stripe test keys (`sk_test_...`) in CI/staging secrets and verify `is_live_stripe_key` guard remains enabled in all non-production builds.

---

## 7. Reporting Security Vulnerabilities

Report suspected security issues (parser crashes/OOMs, multi-tenant Hub bypasses, license verification flaws, or live-bridge privilege issues) privately to **`security@fieldbench.dev`** with a minimal reproducer (input file, CLI command, or HTTP request) and Fieldbench version (`fieldbench --version`). Do not open public GitHub issues for unpatched security vulnerabilities.
