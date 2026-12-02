//! ALGD LTD settled legal pages (`/terms`, `/privacy`, `/refunds`) rendered in the
//! Fieldbench dark-chassis instrument aesthetic.

use crate::security::escape_html;
use axum::response::Html;

pub const LEGAL_ENTITY_BLOCK: &str =
    "ALGD LTD, company number NI744090, 121 Glencam Road, Omagh, Tyrone, BT79 7HB, United Kingdom";
pub const LEGAL_CONTACT_EMAIL: &str = "support@fieldbench.dev";
pub const LEGAL_EFFECTIVE_DATE: &str = "2026-09-28";

pub(crate) const DARK_CHASSIS_CSS: &str = r#"
<style>
[hidden]{display:none!important}
:root{
  --chassis:#0D1014;--panel:#141920;--surface:#1B222C;--line:#2A3441;
  --ink:#ECF1F6;--muted:#9AA8B8;--amber:#F59E0B;--cyan:#22D3EE;
  --emerald:#34D399;--rose:#FB7185;--violet:#A78BFA;
}
*{box-sizing:border-box}
html,body{margin:0;padding:0;background:var(--chassis);color:var(--ink);
  font-family:'IBM Plex Sans',system-ui,-apple-system,sans-serif;line-height:1.6;
  font-variant-numeric:tabular-nums}
code,pre,.mono{font-family:'JetBrains Mono','IBM Plex Mono',ui-monospace,monospace}
.bus-strip{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;
  padding:10px 20px;background:var(--panel);border-bottom:1px solid var(--line);font-size:12px;letter-spacing:.04em}
.brand{color:var(--amber);font-weight:700;letter-spacing:.1em;text-decoration:none}
.sep{color:var(--line);margin:0 8px}
.nav-links a{color:var(--muted);text-decoration:none;margin-left:16px}
.nav-links a:hover,.nav-links a.active{color:var(--ink)}
.container{max-width:860px;margin:32px auto;padding:0 20px 64px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:4px;padding:24px 28px;margin-bottom:20px}
h1{margin:0 0 8px;font-size:24px;font-weight:600;letter-spacing:-.01em}
h2{margin:24px 0 8px;font-size:15px;font-weight:600;text-transform:uppercase;letter-spacing:.06em;color:var(--amber)}
p,li{color:var(--ink);font-size:14px}
.muted{color:var(--muted);font-size:13px}
.meta-bar{display:flex;flex-wrap:wrap;gap:16px;padding:12px 16px;background:var(--surface);
  border:1px solid var(--line);border-radius:3px;font-size:12px;color:var(--muted);margin:16px 0 20px}
.badge{display:inline-block;padding:2px 8px;border-radius:2px;font-size:11px;font-weight:600;letter-spacing:.06em;text-transform:uppercase}
.badge-pass{background:rgba(52,211,153,.15);color:var(--emerald);border:1px solid rgba(52,211,153,.4)}
.badge-fail{background:rgba(251,113,133,.15);color:var(--rose);border:1px solid rgba(251,113,133,.4)}
.badge-amber{background:rgba(245,158,11,.15);color:var(--amber);border:1px solid rgba(245,158,11,.4)}
.code-box{background:#090C10;border:1px solid var(--line);border-radius:3px;padding:14px 16px;
  overflow-x:auto;font-size:13px;color:var(--cyan);word-break:break-all}
.btn{display:inline-block;padding:10px 18px;background:var(--amber);color:#0D1014;font-weight:600;
  text-decoration:none;border-radius:3px;font-size:13px;letter-spacing:.02em}
.btn:hover{filter:brightness(1.06)}
table{width:100%;border-collapse:collapse;font-size:13px;margin-top:12px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line)}
th{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.06em}
footer{margin-top:32px;padding-top:16px;border-top:1px solid var(--line);font-size:12px;color:var(--muted);
  display:flex;flex-wrap:wrap;justify-content:space-between;gap:12px}
footer a{color:var(--muted);text-decoration:none}
footer a:hover{color:var(--ink)}
</style>
"#;

pub(crate) fn render_chassis_page(title: &str, active_nav: &str, body_html: &str) -> String {
    let nav_terms = if active_nav == "terms" {
        " class=\"active\""
    } else {
        ""
    };
    let nav_privacy = if active_nav == "privacy" {
        " class=\"active\""
    } else {
        ""
    };
    let nav_refunds = if active_nav == "refunds" {
        " class=\"active\""
    } else {
        ""
    };

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='4' fill='%230D1014'/%3E%3Crect x='2' y='2' width='28' height='28' rx='2' fill='none' stroke='%232A3441' stroke-width='2'/%3E%3Cpolyline points='4,20 9,20 12,10 16,23 20,12 23,18 28,18' fill='none' stroke='%23F59E0B' stroke-width='2.5' stroke-linecap='square' stroke-linejoin='miter'/%3E%3C/svg%3E">
<title>{title} · Fieldbench</title>
{css}
</head>
<body>
<header class="bus-strip mono">
  <div>
    <a class="brand" href="/">FIELDBENCH</a>
    <span class="sep">·</span>
    <span class="muted">CH0 · CAN-FD 500k/2M · 120Ω TERM</span>
  </div>
  <nav class="nav-links">
    <a href="/">Workbench</a>
    <a href="/terms"{nav_terms}>Terms</a>
    <a href="/privacy"{nav_privacy}>Privacy</a>
    <a href="/refunds"{nav_refunds}>Refunds</a>
  </nav>
</header>
<main class="container">
{body_html}
<footer>
  <span class="mono">Fieldbench · fieldbench.dev</span>
  <span><a href="/terms">Terms</a> · <a href="/privacy">Privacy</a> · <a href="/refunds">Refunds</a> · <a href="mailto:{contact}">{contact}</a></span>
</footer>
</main>
</body>
</html>"#,
        title = escape_html(title),
        css = DARK_CHASSIS_CSS,
        nav_terms = nav_terms,
        nav_privacy = nav_privacy,
        nav_refunds = nav_refunds,
        body_html = body_html,
        contact = LEGAL_CONTACT_EMAIL,
    )
}

/// `GET /terms` and `GET /terms/`
pub async fn terms_page() -> Html<String> {
    let body = format!(
        r#"<article class="card">
  <h1>Terms of Service</h1>
  <div class="meta-bar mono">
    <span>EFFECTIVE: {eff}</span>
    <span>JURISDICTION: NORTHERN IRELAND</span>
    <span>CONTACT: {email}</span>
  </div>

  <h2>1. Service &amp; Seller</h2>
  <p>Fieldbench is provided by {entity}, contact <a href="mailto:{email}" style="color:var(--cyan)">{email}</a>. Fieldbench is a bus engineering platform covering schema analysis, trace decoding, simulation, diagnostics, Signal Temporal Logic assertions, offline Ed25519 licensing, and the hosted Team Trace Hub.</p>

  <h2>2. Pricing &amp; Billing</h2>
  <p>Paid plans — Pro ($490/seat/year or $1,290 perpetual offline key), Team ($1,990/year for 5 seats), and Site / Enterprise ($6,900/year) — are billed in advance through Stripe, Inc. Failed payments are retried for 7 days with notice; after that the hosted account becomes read-only until payment succeeds.</p>

  <h2>3. Your Data &amp; Ownership</h2>
  <p>You own the schemas, bus traces, assertion suites, and compliance reports you create and may export them at any time; we process them strictly to run the service.</p>

  <h2>4. Engineering Disclaimer &amp; Liability</h2>
  <p>The service is provided on a best-efforts basis and is not a substitute for the customer's own professional engineering judgement, functional safety verification, or regulatory obligations. To the extent the law allows, our total liability is limited to the fees paid in the preceding 12 months before the claim, and we exclude liability for consequential loss.</p>

  <h2>5. Cancellation &amp; Retention</h2>
  <p>You may cancel at any time from the Stripe billing portal or by emailing {email}; access continues to the end of the paid period and export stays available for 30 days after that. Refunds follow our <a href="/refunds" style="color:var(--cyan)">Refund Policy</a>.</p>

  <h2>6. Governing Law</h2>
  <p>These Terms are governed by the laws of Northern Ireland. Last updated {eff}.</p>
</article>"#,
        eff = LEGAL_EFFECTIVE_DATE,
        email = LEGAL_CONTACT_EMAIL,
        entity = LEGAL_ENTITY_BLOCK,
    );
    Html(render_chassis_page("Terms of Service", "terms", &body))
}

/// `GET /privacy` and `GET /privacy/`
pub async fn privacy_page() -> Html<String> {
    let body = format!(
        r#"<article class="card">
  <h1>Privacy Notice</h1>
  <div class="meta-bar mono">
    <span>EFFECTIVE: {eff}</span>
    <span>SUB-PROCESSORS: FLY.IO · STRIPE</span>
    <span>COOKIES: 1 SESSION (fb_session)</span>
  </div>

  <h2>1. Data Controller &amp; Zero-Upload Browser Workbench</h2>
  <p>Controller: {entity}. Data-protection contact: <a href="mailto:{email}" style="color:var(--cyan)">{email}</a>.</p>
  <p><strong>Standalone Browser Workbench (100% Local WebAssembly):</strong> When you inspect DBC, KCD, SYM, ARXML, LDF, ODX, ASC, BLF, MF4, TRC, PCAPNG, or CAPL files in the browser Workbench at <code>fieldbench.dev</code>, parsing, plotting, simulation, UDS diagnostics, STL evaluation, and offline Ed25519 licence verification execute locally inside your browser tab. Your schemas and bus captures are never uploaded to our servers unless you explicitly sign in and upload them to a Hosted Team Trace Hub project.</p>

  <h2>2. What We Hold (Hosted Team Hub &amp; Billing Only)</h2>
  <p>When you create a Hosted Team Trace Hub account or purchase a paid licence, we hold account details (email address and salted password digest), the operational engineering records your team uploads to the Team Trace Hub (schemas, bus traces, assertion runs), SHA-256 hashes of issued offline licence keys (never plaintext licence keys), and billing identifiers from Stripe, Inc. — never payment card data. The customer is the controller of the records it uploads; we are the processor.</p>

  <h2>3. Infrastructure &amp; Sub-processors</h2>
  <p>Hosted Team Trace Hub data lives on servers operated by Fly.io (US Virginia) with the SQLite database stored on an encrypted-at-rest volume. Payments and subscription invoicing are handled by Stripe, Inc.</p>

  <h2>4. Cookies &amp; Telemetry</h2>
  <p>One session cookie (<code>fb_session</code>) is used strictly for signed-in Team Trace Hub authentication; there are no analytics cookies, no advertising trackers, and no third-party embeds. Offline CLI and desktop licence verification makes zero phone-home network calls.</p>

  <h2>5. Retention &amp; Rights</h2>
  <p>Service records are kept while the account is open and deleted 30 days after cancellation on request; backups age out in 7 days. Export, correction, and deletion requests go to <a href="mailto:{email}" style="color:var(--cyan)">{email}</a>. Governed by the laws of Northern Ireland. Last updated {eff}.</p>
</article>"#,
        eff = LEGAL_EFFECTIVE_DATE,
        email = LEGAL_CONTACT_EMAIL,
        entity = LEGAL_ENTITY_BLOCK,
    );
    Html(render_chassis_page("Privacy Notice", "privacy", &body))
}

/// `GET /refunds` and `GET /refunds/`
pub async fn refunds_page() -> Html<String> {
    let body = format!(
        r#"<article class="card">
  <h1>Refund &amp; Cancellation Policy</h1>
  <div class="meta-bar mono">
    <span>EFFECTIVE: {eff}</span>
    <span>WINDOW: 14 DAYS FULL REFUND</span>
    <span>CONTACT: {email}</span>
  </div>

  <h2>1. Seller</h2>
  <p>Fieldbench is operated by {entity}. Billing enquiries go to <a href="mailto:{email}" style="color:var(--cyan)">{email}</a>.</p>

  <h2>2. Refunds</h2>
  <p>Cancel any time from the billing portal or by writing to <a href="mailto:{email}" style="color:var(--cyan)">{email}</a>. We offer the current month refunded in full within 14 days of a charge; pro-rata for any month unavailable &gt;48 hours due to our fault.</p>

  <h2>3. Failed Payments &amp; Access</h2>
  <p>Failed payments are retried for 7 days with notice; after that the hosted account becomes read-only until payment succeeds. Service records are retained while the account is open and deleted 30 days after cancellation on request; backups age out in 7 days.</p>

  <h2>4. Governing Law</h2>
  <p>This policy is governed by the laws of Northern Ireland. Last updated {eff}.</p>
</article>"#,
        eff = LEGAL_EFFECTIVE_DATE,
        email = LEGAL_CONTACT_EMAIL,
        entity = LEGAL_ENTITY_BLOCK,
    );
    Html(render_chassis_page("Refund Policy", "refunds", &body))
}
