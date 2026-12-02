/**
 * Tab 7: License & Team Hub
 * Offline Ed25519 key verification inside WebAssembly (`verify_license`) with localStorage
 * persistence, 9-feature entitlement matrix, and live Team Trace Hub client (`/api/v1/*`).
 */

import {
  HUB_TOKEN_STORAGE_KEY,
  LICENSE_STORAGE_KEY,
  emit,
  notify,
  on,
  state,
} from "./state.js";
import { esc } from "./wasm_bridge.js";

const ALL_FEATURES = [
  { key: "unlimited_trace", label: "Unlimited Trace Sizes", tier: "Pro+" },
  { key: "mf4_blf_export", label: "Binary MF4 / BLF Export", tier: "Pro+" },
  { key: "restbus_sim", label: "Restbus & Fault Simulator", tier: "Pro+" },
  { key: "capl_transpile", label: "Vector CAPL Transpiler", tier: "Pro+" },
  { key: "uds_flash", label: "ISO 14229 UDS Flasher", tier: "Pro+" },
  { key: "stl_assertions", label: "STL Temporal Assertions", tier: "Pro+" },
  { key: "ci_reports", label: "CI Reports (JUnit/SARIF)", tier: "Team+" },
  { key: "team_hub", label: "Team Trace Hub Sync", tier: "Team+" },
  { key: "fleet_hil", label: "Fleet HIL Runners", tier: "Site" },
];

export function initLicenseView(root, actions) {
  root.innerHTML = `
    <div class="split-2">
      <!-- Offline Ed25519 License Panel -->
      <div class="panel">
        <div class="panel-header">
          <div class="panel-title">
            OFFLINE ED25519 LICENSE
            <span class="panel-subtitle">Verified locally in WASM · Zero phone-home</span>
          </div>
          <span class="pill" id="lic-status-pill">COMMUNITY</span>
        </div>

        <div class="panel-body" style="display:flex;flex-direction:column;gap:12px;">
          <div class="ecu-state-grid" id="lic-claims-grid"></div>

          <div class="control-row">
            <label class="control-label" for="lic-key-input"><span>ACTIVATE OFFLINE KEY (FB1-…)</span><span class="muted">Stored in browser localStorage</span></label>
            <textarea id="lic-key-input" class="textarea" rows="3" placeholder="FB1-eyJrZXlfaWQiOi..."></textarea>
          </div>

          <div class="toolbar">
            <button type="button" class="btn btn-sm btn-primary" id="lic-verify-btn">Verify &amp; Activate Key</button>
            <button type="button" class="btn btn-sm" id="lic-clear-btn">Clear Stored Key</button>
            <a class="btn btn-sm" href="https://billing.stripe.com/p/login/3cI3cwcS0c3Lbc5ceh9fW00" target="_blank" rel="noopener noreferrer">Manage Billing &amp; Invoices</a>
          </div>

          <div style="border-top:1px solid var(--border-hairline);padding-top:10px;">
            <div class="panel-title" style="margin-bottom:8px;">Feature Entitlement Matrix</div>
            <div class="entitlement-grid" id="lic-entitlements"></div>
          </div>
        </div>
      </div>

      <!-- Team Trace Hub Connection Panel -->
      <div class="panel">
        <div class="panel-header">
          <div class="panel-title">
            TEAM TRACE HUB CONNECTION
            <span class="panel-subtitle">Optional self-hosted or managed fb-hub backend</span>
          </div>
          <span class="pill" id="hub-conn-pill">CHECKING…</span>
        </div>

        <div class="panel-body" style="display:flex;flex-direction:column;gap:12px;">
          <div class="toolbar">
            <input type="text" id="hub-url-input" class="input mono" placeholder="Same-origin (default) or http://127.0.0.1:8787" style="flex:1;min-width:190px;" aria-label="Team Hub URL">
            <button type="button" class="btn btn-sm" id="hub-probe-btn">Check /api/v1/health</button>
          </div>

          <div id="hub-health-box" class="code-output muted" style="min-height:60px;">Probing /api/v1/health…</div>

          <!-- Auth Form -->
          <div id="hub-auth-box" style="border-top:1px solid var(--border-hairline);padding-top:10px;display:flex;flex-direction:column;gap:8px;">
            <div class="panel-title">Hub Sign In / Register</div>
            <div class="toolbar">
              <input type="email" id="hub-email" class="input" placeholder="engineer@company.com" style="flex:1;min-width:160px;" aria-label="Hub email">
              <input type="password" id="hub-password" class="input" placeholder="Password" style="flex:1;min-width:130px;" aria-label="Hub password">
            </div>
            <div class="toolbar">
              <button type="button" class="btn btn-sm btn-primary" id="hub-login-btn">Sign In</button>
              <button type="button" class="btn btn-sm" id="hub-register-btn">Create Account</button>
              <button type="button" class="btn btn-sm btn-danger" id="hub-logout-btn" hidden>Sign Out</button>
            </div>
          </div>

          <!-- Projects Panel -->
          <div id="hub-projects-box" style="border-top:1px solid var(--border-hairline);padding-top:10px;display:flex;flex-direction:column;gap:8px;">
            <div class="panel-title">Team Projects</div>
            <form id="hub-create-project-form" class="toolbar">
              <input type="text" id="hub-new-project-name" class="input" placeholder="New project name (e.g. EV-600 Bench)" style="flex:1;min-width:170px;" aria-label="New project name">
              <button type="submit" class="btn btn-xs btn-cyan">Create Project</button>
              <button type="button" class="btn btn-xs" id="hub-refresh-projects-btn">Refresh</button>
            </form>
            <div class="table-scroll" style="max-height:190px;overflow-y:auto;border:1px solid var(--border-hairline);">
              <table class="data-table">
                <thead>
                  <tr><th>Project</th><th>ID</th><th>Description</th></tr>
                </thead>
                <tbody id="hub-projects-tbody">
                  <tr><td colspan="3" class="mono muted">Sign in to a live fb-hub server to list and sync projects.</td></tr>
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </div>
    </div>
  `;

  const keyInput = root.querySelector("#lic-key-input");
  const hubUrlInput = root.querySelector("#hub-url-input");
  const hubHealthBox = root.querySelector("#hub-health-box");
  const hubConnPill = root.querySelector("#hub-conn-pill");
  const hubLogoutBtn = root.querySelector("#hub-logout-btn");
  const projectsTbody = root.querySelector("#hub-projects-tbody");

  function renderLicense() {
    const lic = state.licenseStatus || {
      valid: false,
      tier: "free",
      tier_display: "Community (Free)",
      claims: null,
      reason: "Community (Free) mode",
      features: [],
    };

    const pill = root.querySelector("#lic-status-pill");
    const tierUpper = String(lic.tier || "free").toUpperCase();
    pill.textContent = lic.valid ? `${tierUpper} ACTIVE` : "COMMUNITY";
    pill.className = `pill ${lic.valid ? "pill-pass" : "pill-warn"}`;

    const c = lic.claims;
    const expiry = c
      ? c.expires_at
        ? new Date(Number(c.expires_at) * 1000).toISOString().slice(0, 10)
        : "Perpetual"
      : "—";

    root.querySelector("#lic-claims-grid").innerHTML = [
      { label: "Active Tier", val: lic.tier_display || tierUpper },
      { label: "License Holder", val: c?.email || "Unlicensed (Community)" },
      { label: "Organisation", val: c?.org || "—" },
      { label: "Seats / Expiry", val: c ? `${c.seats} seat(s) · ${expiry}` : "Local tab" },
      { label: "Verification", val: lic.reason || (lic.valid ? "Valid Ed25519 signature" : "Free tier") },
    ]
      .map(
        (item) => `<div class="gauge-card">
          <span class="gauge-label">${esc(item.label)}</span>
          <span class="mono" style="font-size:12px;font-weight:600;word-break:break-word;">${esc(item.val)}</span>
        </div>`
      )
      .join("");

    const enabled = new Set(lic.features || []);
    root.querySelector("#lic-entitlements").innerHTML = ALL_FEATURES.map((f) => {
      const ok = enabled.has(f.key);
      return `<div class="entitlement-item">
        <span>${esc(f.label)}</span>
        <span class="pill ${ok ? "pill-pass" : ""}">${ok ? "UNLOCKED" : esc(f.tier)}</span>
      </div>`;
    }).join("");
  }

  function hubBase() {
    return (hubUrlInput.value.trim() || state.hubBaseUrl || "").replace(/\/+$/, "");
  }

  async function hubRequest(method, apiPath, body = undefined) {
    const url = `${hubBase()}${apiPath}`;
    const headers = { Accept: "application/json" };
    if (state.hubToken) headers["Authorization"] = `Bearer ${state.hubToken}`;
    const init = { method, headers };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(body);
    }
    const resp = await fetch(url, init);
    const txt = await resp.text();
    let parsed = null;
    try {
      parsed = txt ? JSON.parse(txt) : {};
    } catch {
      parsed = { raw: txt };
    }
    if (!resp.ok) {
      throw new Error(parsed?.error || parsed?.message || `HTTP ${resp.status}`);
    }
    return parsed;
  }

  function renderHub() {
    if (state.hubHealth) {
      hubConnPill.textContent = "HUB ONLINE";
      hubConnPill.className = "pill pill-pass";
      const links = state.hubHealth.buy_links ? Object.keys(state.hubHealth.buy_links).join(", ") : "none configured";
      hubHealthBox.textContent =
        `Status: ${state.hubHealth.status || "ok"} · Version: ${state.hubHealth.version || state.version}\n` +
        `Buy links advertised: ${links}\n` +
        `Auth session: ${state.hubToken ? "Bearer token active" : "Not signed in"}`;
    } else {
      hubConnPill.textContent = "STANDALONE WASM";
      hubConnPill.className = "pill pill-cyan";
      hubHealthBox.textContent =
        "Running in standalone zero-server WebAssembly mode (no fb-hub backend detected on this origin).\n" +
        "Start `fieldbench serve` or enter a Team Hub URL above to sync projects and shareable trace permalinks.";
    }

    hubLogoutBtn.hidden = !state.hubToken;

    if (state.hubProjects.length > 0) {
      projectsTbody.innerHTML = state.hubProjects
        .map(
          (p) => `<tr>
            <td><strong>${esc(p.name || p.id)}</strong></td>
            <td class="mono muted">${esc(p.id || "—")}</td>
            <td class="muted">${esc(p.description || "—")}</td>
          </tr>`
        )
        .join("");
    } else {
      projectsTbody.innerHTML = `<tr><td colspan="3" class="mono muted">${
        state.hubToken ? "No projects yet. Create one above." : "Sign in to a live fb-hub server to list and sync projects."
      }</td></tr>`;
    }
  }

  async function refreshProjects() {
    if (!state.hubToken) return;
    try {
      const res = await hubRequest("GET", "/api/v1/projects");
      state.hubProjects = Array.isArray(res) ? res : res.projects || [];
      renderHub();
    } catch (err) {
      notify(`Could not list Hub projects: ${err.message}`, "warn");
    }
  }

  // Bind license actions
  root.querySelector("#lic-verify-btn").addEventListener("click", () => {
    const key = keyInput.value.trim();
    if (!key) {
      notify("Paste an FB1-… offline license key first.", "warn");
      return;
    }
    const res = actions.applyLicenseKey(key, true);
    renderLicense();
    notify(
      res.valid ? `Activated ${res.tier_display} license offline.` : `Invalid license: ${res.reason}`,
      res.valid ? "ok" : "err"
    );
  });

  root.querySelector("#lic-clear-btn").addEventListener("click", () => {
    localStorage.removeItem(LICENSE_STORAGE_KEY);
    keyInput.value = "";
    actions.applyLicenseKey("", false);
    renderLicense();
    notify("Cleared license key — reverted to Community (Free) tier.", "info");
  });

  // Bind Hub actions
  root.querySelector("#hub-probe-btn").addEventListener("click", async () => {
    state.hubBaseUrl = hubUrlInput.value.trim();
    await actions.probeHubHealth(state.hubBaseUrl);
    renderHub();
    if (state.hubHealth && state.hubToken) {
      await refreshProjects();
    }
  });

  async function doAuth(endpoint, verb) {
    const email = root.querySelector("#hub-email").value.trim();
    const password = root.querySelector("#hub-password").value;
    if (!email || !password) {
      notify("Enter email and password first.", "warn");
      return;
    }
    try {
      const res = await hubRequest("POST", endpoint, { email, password });
      const tok = res.token || res.access_token || "";
      if (tok) {
        state.hubToken = tok;
        localStorage.setItem(HUB_TOKEN_STORAGE_KEY, tok);
      }
      state.hubUser = res.user || { email };
      notify(`${verb} succeeded for ${email}.`, "ok");
      renderHub();
      await refreshProjects();
    } catch (err) {
      notify(`${verb} failed: ${err.message}`, "err");
    }
  }

  root.querySelector("#hub-login-btn").addEventListener("click", () => doAuth("/api/v1/auth/login", "Sign in"));
  root.querySelector("#hub-register-btn").addEventListener("click", () => doAuth("/api/v1/auth/register", "Account registration"));
  root.querySelector("#hub-logout-btn").addEventListener("click", () => {
    state.hubToken = "";
    state.hubUser = null;
    state.hubProjects = [];
    localStorage.removeItem(HUB_TOKEN_STORAGE_KEY);
    renderHub();
    notify("Signed out of Team Hub.", "info");
  });

  root.querySelector("#hub-create-project-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const inp = root.querySelector("#hub-new-project-name");
    const name = inp.value.trim();
    if (!name) return;
    if (!state.hubToken) {
      notify("Sign in to fb-hub first.", "warn");
      return;
    }
    try {
      await hubRequest("POST", "/api/v1/projects", { name, description: "Created from Fieldbench Workbench" });
      inp.value = "";
      notify(`Created Hub project '${name}'.`, "ok");
      await refreshProjects();
    } catch (err) {
      notify(`Create project failed: ${err.message}`, "err");
    }
  });

  root.querySelector("#hub-refresh-projects-btn").addEventListener("click", refreshProjects);

  on("license-updated", renderLicense);
  on("hub-updated", renderHub);
  on("tab-changed", (tab) => {
    if (tab === "license") {
      renderLicense();
      renderHub();
    }
  });

  renderLicense();
  renderHub();
}
