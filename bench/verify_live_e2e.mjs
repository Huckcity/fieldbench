#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { chromium } = require(path.resolve(".tools/pw/node_modules/playwright-core"));

const BASE_URL = process.env.FB_BASE_URL || "http://127.0.0.1:8787";
const SHOTS_DIR = path.resolve("tmp-shots");
const TEST_EMAIL = process.env.FB_SANDBOX_EMAIL || "sandbox-test@fieldbench.dev";
const RUN_STRIPE = process.env.FB_RUN_STRIPE !== "0";

fs.mkdirSync(SHOTS_DIR, { recursive: true });

async function main() {
  const browser = await chromium.launch({
    executablePath: "/usr/bin/google-chrome",
    headless: true,
    args: ["--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage"],
  });

  const consoleErrors = [];
  const pageErrors = [];

  try {
    // 1. Desktop 1280x800 audit across all 7 views + legal pages
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
    const page = await ctx.newPage();
    page.on("console", (msg) => {
      if (msg.type() === "error") consoleErrors.push(msg.text());
    });
    page.on("pageerror", (err) => pageErrors.push(String(err)));

    await page.goto(BASE_URL, { waitUntil: "networkidle", timeout: 30000 });
    // Wait for WASM EV-600 boot (STL status pill shows PASS)
    await page.waitForFunction(
      () => document.body.innerText.includes("15/15") || document.body.innerText.includes("PASS"),
      { timeout: 30000 }
    );
    await page.waitForTimeout(400);

    const desktopOverflows = {};
    const checkOverflow = async (label) => {
      const m = await page.evaluate(() => ({
        sw: document.documentElement.scrollWidth,
        cw: document.documentElement.clientWidth,
      }));
      desktopOverflows[label] = Math.max(0, m.sw - m.cw);
      if (m.sw > m.cw + 1) {
        throw new Error(`Desktop horizontal overflow on ${label}: scrollWidth=${m.sw} > clientWidth=${m.cw}`);
      }
    };

    await checkOverflow("overview");
    await page.screenshot({ path: path.join(SHOTS_DIR, "overview-desktop.png"), fullPage: false });

    // Check health buy link wired into Pro buy CTA
    const proHref = await page.evaluate(() => {
      const links = [...document.querySelectorAll("a[href]")];
      const pro = links.find((a) => a.href.includes("buy.stripe.com/test_"));
      return pro ? pro.href : null;
    });
    if (RUN_STRIPE && !proHref) {
      throw new Error("Expected Pro buy button to link to a https://buy.stripe.com/test_ sandbox payment link");
    }

    // Visit Trace & Oscilloscope (Tab 2)
    await page.keyboard.press("2");
    await page.waitForTimeout(450);
    await checkOverflow("trace");
    await page.screenshot({ path: path.join(SHOTS_DIR, "trace-oscilloscope.png"), fullPage: false });

    // Visit Bit Matrix & Schema (Tab 3)
    await page.keyboard.press("3");
    await page.waitForTimeout(350);
    await checkOverflow("schema");
    await page.screenshot({ path: path.join(SHOTS_DIR, "bit-matrix.png"), fullPage: false });

    // Visit Restbus & CAPL Sim (Tab 4)
    await page.keyboard.press("4");
    await page.waitForTimeout(350);
    await checkOverflow("sim");
    await page.screenshot({ path: path.join(SHOTS_DIR, "sim-capl.png"), fullPage: false });

    // Visit UDS & OBD-II Diagnostics (Tab 5) and run 64 KB ISO-TP flash
    await page.keyboard.press("5");
    await page.waitForTimeout(350);
    const flashBtn = page.locator("button", { hasText: /Flash 64 KB|64 KB/i }).first();
    if (await flashBtn.isVisible().catch(() => false)) {
      await flashBtn.click();
      await page.waitForTimeout(600);
    }
    await checkOverflow("diag");
    await page.screenshot({ path: path.join(SHOTS_DIR, "uds-flash.png"), fullPage: false });

    // Visit STL Assertion Lab (Tab 6)
    await page.keyboard.press("6");
    await page.waitForTimeout(350);
    await checkOverflow("stl");
    await page.screenshot({ path: path.join(SHOTS_DIR, "stl-lab.png"), fullPage: false });

    // Visit License & Team Hub (Tab 7)
    await page.keyboard.press("7");
    await page.waitForTimeout(350);
    await checkOverflow("license");

    // Check legal routes served by fb-hub
    for (const legalPath of ["/terms", "/privacy", "/refunds"]) {
      const resp = await page.goto(`${BASE_URL}${legalPath}`, { waitUntil: "domcontentloaded" });
      if (resp.status() !== 200) throw new Error(`${legalPath} returned ${resp.status()}`);
      const txt = await page.locator("body").innerText();
      if (legalPath !== "/refunds" && !txt.includes("ALGD LTD")) {
        throw new Error(`${legalPath} missing ALGD LTD`);
      }
      if (/\bVAT\b/i.test(txt)) throw new Error(`${legalPath} should not contain VAT`);
      if (/test mode/i.test(txt)) throw new Error(`${legalPath} should not contain 'test mode'`);
    }

    // 2. Mobile 390x844 audit across views
    const mobCtx = await browser.newContext({ viewport: { width: 390, height: 844 } });
    const mobPage = await mobCtx.newPage();
    mobPage.on("console", (msg) => {
      if (msg.type() === "error") consoleErrors.push(`[mobile] ${msg.text()}`);
    });
    mobPage.on("pageerror", (err) => pageErrors.push(`[mobile] ${String(err)}`));

    await mobPage.goto(BASE_URL, { waitUntil: "networkidle", timeout: 30000 });
    await mobPage.waitForFunction(
      () => document.body.innerText.includes("15/15") || document.body.innerText.includes("PASS"),
      { timeout: 30000 }
    );
    await mobPage.waitForTimeout(400);

    const mobileOverflows = {};
    for (const [key, label] of [
      ["1", "overview"],
      ["2", "trace"],
      ["3", "schema"],
      ["4", "sim"],
      ["5", "diag"],
      ["6", "stl"],
      ["7", "license"],
    ]) {
      await mobPage.keyboard.press(key);
      await mobPage.waitForTimeout(250);
      const m = await mobPage.evaluate(() => ({
        sw: document.documentElement.scrollWidth,
        cw: document.documentElement.clientWidth,
      }));
      mobileOverflows[label] = Math.max(0, m.sw - m.cw);
      if (m.sw > m.cw + 1) {
        throw new Error(`Mobile 390px horizontal overflow on ${label}: scrollWidth=${m.sw} > clientWidth=${m.cw}`);
      }
      if (label === "overview") {
        await mobPage.screenshot({ path: path.join(SHOTS_DIR, "overview-mobile.png"), fullPage: false });
      }
    }
    await mobCtx.close();

    // 3. Real Stripe ALGD Tests Sandbox Checkout (4242 card -> /claim -> Ed25519 key -> Workbench unlock)
    let mintedKey = null;
    let sessionId = null;
    let singleUseBlocked = false;
    let wasmVerifiedTier = null;

    if (RUN_STRIPE && proHref) {
      const stripePage = await ctx.newPage();
      await stripePage.goto(proHref, { waitUntil: "domcontentloaded", timeout: 60000 });
      await stripePage.locator("#email").waitFor({ state: "visible", timeout: 30000 });
      await stripePage.locator("#email").click();
      await stripePage.locator("#email").pressSequentially(TEST_EMAIL, { delay: 15 });

      const cardVisible = await stripePage.locator("#cardNumber").isVisible().catch(() => false);
      if (!cardVisible) {
        const cardAcc = stripePage.locator('[data-testid="card-accordion-item"]');
        if (await cardAcc.isVisible().catch(() => false)) {
          await cardAcc.click({ force: true });
        }
      }
      await stripePage.locator("#cardNumber").waitFor({ state: "visible", timeout: 20000 });
      await stripePage.locator("#cardNumber").click();
      await stripePage.locator("#cardNumber").pressSequentially("4242424242424242", { delay: 10 });
      await stripePage.locator("#cardExpiry").click();
      await stripePage.locator("#cardExpiry").pressSequentially("1234", { delay: 10 });
      await stripePage.locator("#cardCvc").click();
      await stripePage.locator("#cardCvc").pressSequentially("123", { delay: 10 });

      // Fill any other visible empty required inputs (e.g. billing address/country) before submit
      const extraFields = [
        ["#billingAddressLine1", "121 Glencam Road"],
        ["#billingLocality", "Omagh"],
        ["#billingPostalCode", "BT79 7HB"],
        ["#billingName", "Ada Bench"],
      ];
      for (const [sel, text] of extraFields) {
        const loc = stripePage.locator(sel);
        if (await loc.isVisible().catch(() => false)) {
          const val = await loc.inputValue().catch(() => "");
          if (!val) {
            await loc.click();
            await loc.pressSequentially(text, { delay: 10 });
          }
        }
      }

      // Click submit button at its centre (per stripe-sandbox skill)
      const submitBtn = stripePage.locator('button[type="submit"]').first();
      await submitBtn.waitFor({ state: "visible", timeout: 15000 });
      await submitBtn.scrollIntoViewIfNeeded();
      await stripePage.waitForTimeout(300);
      const box = await submitBtn.boundingBox();
      if (box) {
        await stripePage.mouse.click(box.x + box.width / 2, box.y + box.height / 2);
      } else {
        await submitBtn.click();
      }

      try {
        await stripePage.waitForURL(/127\.0\.0\.1:8787\/claim/, { timeout: 60000 });
      } catch (err) {
        await stripePage.screenshot({ path: path.join(SHOTS_DIR, "stripe-debug.png"), fullPage: true }).catch(() => {});
        const debugText = await stripePage.locator("body").innerText().catch(() => "");
        console.error("STRIPE_DEBUG_URL:", stripePage.url());
        console.error("STRIPE_DEBUG_TEXT:", debugText.slice(0, 1200));
        throw err;
      }
      const claimUrl = new URL(stripePage.url());
      sessionId = claimUrl.searchParams.get("session_id");

      // Assert minted Ed25519 key by text
      await stripePage.locator("#license-key").waitFor({ state: "attached", timeout: 15000 });
      mintedKey = (await stripePage.locator("#license-key").innerText()).trim();
      if (!mintedKey.startsWith("FB1-") || !mintedKey.includes(".")) {
        throw new Error(`Unexpected minted key format: ${mintedKey.slice(0, 32)}`);
      }
      await stripePage.screenshot({ path: path.join(SHOTS_DIR, "claim-sandbox.png"), fullPage: false });

      // Single-use enforcement check on reload
      await stripePage.reload({ waitUntil: "domcontentloaded" });
      const reloadBody = await stripePage.locator("body").innerText();
      singleUseBlocked = /already claimed/i.test(reloadBody) && !reloadBody.includes(mintedKey);
      if (!singleUseBlocked) {
        throw new Error("Single-use claim check failed: reloading /claim did not block re-issuance");
      }

      // Activate minted key directly in the browser Workbench WASM verifier
      await stripePage.goto(BASE_URL, { waitUntil: "networkidle", timeout: 30000 });
      await stripePage.waitForFunction(
        () => document.body.innerText.includes("15/15") || document.body.innerText.includes("PASS"),
        { timeout: 30000 }
      );
      await stripePage.keyboard.press("7");
      await stripePage.waitForTimeout(300);
      const licInput = stripePage.locator("#view-license textarea:visible, #view-license input[type='text']:visible").first();
      await licInput.fill(mintedKey);
      const verifyBtn = stripePage.locator("#view-license button:visible").filter({ hasText: /Verify|Activate/i }).first();
      await verifyBtn.click();
      await stripePage.waitForTimeout(400);
      const bodyAfter = await stripePage.locator("body").innerText();
      if (/\bPRO\b/i.test(bodyAfter) && bodyAfter.includes(TEST_EMAIL)) {
        wasmVerifiedTier = "pro";
      } else {
        throw new Error("WASM Workbench did not reflect PRO tier and email after activating sandbox key");
      }
      await stripePage.close();
    }

    await ctx.close();

    if (consoleErrors.length > 0 || pageErrors.length > 0) {
      throw new Error(`Browser errors detected: console=${JSON.stringify(consoleErrors)} page=${JSON.stringify(pageErrors)}`);
    }

    console.log(
      JSON.stringify(
        {
          ok: true,
          desktopOverflows,
          mobileOverflows,
          consoleErrors: consoleErrors.length,
          pageErrors: pageErrors.length,
          proHref,
          sessionId,
          mintedKey,
          singleUseBlocked,
          wasmVerifiedTier,
          shots: fs.readdirSync(SHOTS_DIR).sort(),
        },
        null,
        2
      )
    );
  } finally {
    await browser.close();
  }
}

main().catch((err) => {
  console.error("VERIFY_LIVE_E2E_FAILED:", err);
  process.exit(1);
});
