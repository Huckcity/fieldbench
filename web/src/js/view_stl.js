/**
 * Tab 6: STL Assertion Lab
 * Editable .fbt quantitative Signal Temporal Logic suite editor, inline formula evaluator,
 * Pass/Fail/Margin verdict table with 1-click jump to Oscilloscope violation interval,
 * Baseline Regression Diff panel, and CI compliance report downloads (JUnit, SARIF, HTML, MD).
 */

import {
  emit,
  hasFeature,
  jumpToScopeInterval,
  notify,
  on,
  state,
} from "./state.js";
import {
  downloadText,
  esc,
  fmtCanId,
  fmtInt,
  fmtNum,
  fmtSec,
  fmtSigned,
} from "./wasm_bridge.js";

const REPORT_EXPORTS = [
  { kind: "markdown", label: "Markdown Summary", ext: "md", mime: "text/markdown;charset=utf-8", pro: false },
  { kind: "junit", label: "JUnit XML", ext: "xml", mime: "application/xml;charset=utf-8", pro: true },
  { kind: "sarif", label: "SARIF 2.1 JSON", ext: "sarif.json", mime: "application/json;charset=utf-8", pro: true },
  { kind: "html", label: "Standalone HTML", ext: "html", mime: "text/html;charset=utf-8", pro: true },
];

export function initStlView(root, actions) {
  root.innerHTML = `
    <!-- Suite Editor & Quick Inline STL Evaluator -->
    <div class="split-2">
      <div class="panel">
        <div class="panel-header">
          <div class="panel-title">
            STL ASSERTION SUITE (.fbt)
            <span class="panel-subtitle">Fast O(N) Lemire/Donzé quantitative evaluator</span>
          </div>
          <div class="toolbar">
            <label class="mono muted" style="font-size:11.5px;">dt (ms)
              <input type="number" id="stl-dt-ms" class="input mono" value="10" min="1" max="500" style="width:62px;margin-left:4px;">
            </label>
            <button type="button" class="btn btn-xs btn-primary" id="stl-run-suite-btn">Evaluate Suite</button>
          </div>
        </div>
        <div class="panel-body">
          <textarea id="stl-fbt-editor" class="textarea" rows="12" spellcheck="false" aria-label="STL Assertion Suite Editor"></textarea>
        </div>
      </div>

      <div style="display:flex;flex-direction:column;gap:14px;min-width:0;">
        <div class="panel">
          <div class="panel-header">
            <h3 class="panel-title">Quick Inline STL Formula Check</h3>
          </div>
          <div class="panel-body" style="display:flex;flex-direction:column;gap:10px;">
            <form id="stl-inline-form" class="toolbar">
              <input type="text" id="stl-inline-input" class="input mono" style="flex:1;min-width:200px;" value="always (BMS_PackStatus.PackTemp <= 60.0)" aria-label="Inline STL Formula">
              <button type="submit" class="btn btn-sm btn-cyan">Check Formula</button>
            </form>
            <div id="stl-inline-result" class="code-output muted" style="min-height:76px;">Enter any STL/MTL formula (e.g. always, eventually[0ms, 50ms], rise(...), bus_load(0) &lt; 70, cycle_jitter(0x100) &lt; 2ms) and press Check Formula.</div>
          </div>
        </div>

        <div class="panel">
          <div class="panel-header">
            <h3 class="panel-title">Export CI Compliance Reports</h3>
            <span class="panel-subtitle">Markdown free · JUnit / SARIF / HTML unlock with Pro ($490/yr)</span>
          </div>
          <div class="panel-body">
            <div class="toolbar" id="stl-export-toolbar">
              ${REPORT_EXPORTS.map(
                (r) => `<button type="button" class="btn btn-sm" data-export-report="${r.kind}">
                  ${esc(r.label)}${r.pro ? ` <span class="tier-tag tier-tag-pro">PRO</span>` : ""}
                </button>`
              ).join("")}
            </div>
          </div>
        </div>
      </div>
    </div>

    <!-- Verdict Table -->
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">
          QUANTITATIVE ASSERTION VERDICTS
          <span class="panel-subtitle" id="stl-verdict-summary">Waiting for evaluation…</span>
        </div>
        <span class="panel-subtitle">Click any FAIL row to jump straight to Oscilloscope violation band</span>
      </div>
      <div class="table-scroll">
        <table class="data-table">
          <thead>
            <tr>
              <th>Status</th>
              <th>Assertion Name</th>
              <th>Robustness Margin</th>
              <th>Worst Time</th>
              <th>Violations</th>
              <th>Root-Cause Blame / Formula</th>
            </tr>
          </thead>
          <tbody id="stl-verdicts-tbody"></tbody>
        </table>
      </div>
    </div>

    <!-- Baseline Regression Diff Panel -->
    <div class="panel">
      <div class="panel-header">
        <div class="panel-title">
          BASELINE TRACE REGRESSION DIFF
          <span class="panel-subtitle" id="stl-baseline-meta">Clean EV-600 baseline captured on boot</span>
        </div>
        <div class="toolbar">
          <button type="button" class="btn btn-xs" id="stl-set-baseline-btn">Set Current as Baseline</button>
          <button type="button" class="btn btn-xs btn-primary" id="stl-run-diff-btn">Diff vs Baseline</button>
        </div>
      </div>
      <div class="panel-body" id="stl-diff-container">
        <span class="mono muted" style="font-size:12px;">Run a fault scenario (e.g. Thermal Overload or Corrupted BMS CRC) and click "Diff vs Baseline" to quantify signal RMSE drift, cycle jitter shifts, and STL robustness regressions.</span>
      </div>
    </div>
  `;

  const editor = root.querySelector("#stl-fbt-editor");
  const summaryEl = root.querySelector("#stl-verdict-summary");
  const tbody = root.querySelector("#stl-verdicts-tbody");
  const diffContainer = root.querySelector("#stl-diff-container");
  const baselineMeta = root.querySelector("#stl-baseline-meta");

  function renderVerdicts() {
    if (!editor.value && state.fbtSource) {
      editor.value = state.fbtSource;
    }

    const rep = state.suiteReport;
    if (!rep) {
      summaryEl.textContent = "No suite evaluated yet.";
      tbody.innerHTML = `<tr><td colspan="6" class="mono muted" style="padding:14px;">Click "Evaluate Suite" above.</td></tr>`;
      return;
    }

    summaryEl.textContent =
      `${rep.suite_name} · ${rep.passed} PASS, ${rep.failed} FAIL, ${rep.inconclusive} INCONCLUSIVE · ${fmtInt(rep.frame_count)} frames (${(Number(rep.trace_duration_ns) / 1e9).toFixed(2)}s) · eval ${(Number(rep.total_eval_us) / 1000).toFixed(2)} ms`;

    tbody.innerHTML = (rep.verdicts || [])
      .map((v, idx) => {
        const badgeCls = v.outcome === "pass"
          ? "pill-pass"
          : v.outcome === "fail"
            ? "pill-fail"
            : "pill-warn";
        const marginCls = v.outcome === "fail" ? "text-fail" : v.outcome === "pass" ? "text-pass" : "text-amber";
        const unit = v.unit ? ` ${v.unit}` : "";
        const worst = v.worst_time_ns !== null && v.worst_time_ns !== undefined ? fmtSec(v.worst_time_ns, 3) : "—";
        const violCount = (v.violations || []).length;
        const blame = violCount > 0 ? v.violations[0].blame : v.formula;
        const clickable = violCount > 0 ? `class="row-clickable row-error" data-verdict-idx="${idx}" title="Jump to violation band on Oscilloscope"` : "";

        return `<tr ${clickable}>
          <td><span class="pill ${badgeCls}">${esc(String(v.outcome).toUpperCase())}</span></td>
          <td><strong>${esc(v.name)}</strong></td>
          <td class="mono ${marginCls}"><strong>${fmtSigned(v.robustness, 3)}${esc(unit)}</strong></td>
          <td class="mono">${esc(worst)}</td>
          <td class="mono">${violCount}</td>
          <td class="mono muted" style="font-size:11.5px;">${esc(blame)}</td>
        </tr>`;
      })
      .join("");

    tbody.querySelectorAll("tr[data-verdict-idx]").forEach((tr) => {
      tr.addEventListener("click", () => {
        const v = rep.verdicts[Number(tr.dataset.verdictIdx)];
        const first = v?.violations?.[0];
        if (!first) return;
        jumpToScopeInterval(first.start_ns, first.end_ns, v.formula || "");
        notify(`Jumped to '${v.name}' violation at ${fmtSec(first.worst_time_ns, 3)}.`, "warn");
      });
    });

    if (state.traceSummary?.has_baseline) {
      baselineMeta.textContent = "Baseline trace active — ready for regression diff";
    }
  }

  function renderDiff(res) {
    if (!res) return;
    const statusPill = res.has_regressions
      ? `<span class="pill pill-fail">REGRESSIONS DETECTED</span>`
      : `<span class="pill pill-pass">NO REGRESSIONS</span>`;

    const added = (res.added_ids || []).map((id) => fmtCanId(id, id > 0x7ff)).join(", ") || "none";
    const removed = (res.removed_ids || []).map((id) => fmtCanId(id, id > 0x7ff)).join(", ") || "none";

    const sigRows = (res.signal_diffs || [])
      .slice(0, 12)
      .map(
        (d) => `<tr>
          <td class="mono">${esc(d.signal_path)}</td>
          <td class="mono">${fmtNum(d.max_abs_diff, 3)}</td>
          <td class="mono">${fmtNum(d.rmse, 3)}</td>
          <td class="mono muted">${fmtNum(d.baseline_mean, 2)} → ${fmtNum(d.candidate_mean, 2)}</td>
          <td class="mono muted">${fmtSec(d.max_diff_time_ns, 3)}</td>
        </tr>`
      )
      .join("");

    const stlRows = (res.assertion_deltas || [])
      .map(
        (a) => `<tr class="${a.regressed ? "row-error" : ""}">
          <td><strong>${esc(a.name)}</strong></td>
          <td class="mono">${fmtSigned(a.baseline_robustness, 3)}</td>
          <td class="mono">${fmtSigned(a.candidate_robustness, 3)}</td>
          <td class="mono ${a.regressed ? "text-fail" : "text-pass"}">${fmtSigned(a.delta, 3)}</td>
          <td><span class="pill ${a.regressed ? "pill-fail" : "pill-pass"}">${a.regressed ? "REGRESSED" : "OK"}</span></td>
        </tr>`
      )
      .join("");

    diffContainer.innerHTML = `
      <div style="display:flex;flex-direction:column;gap:12px;">
        <div class="toolbar">
          ${statusPill}
          <span class="mono muted" style="font-size:12px;">
            Baseline: <strong>${fmtInt(res.baseline_frames)}</strong> frames · Candidate: <strong>${fmtInt(res.candidate_frames)}</strong> frames · Added IDs: <strong>${esc(added)}</strong> · Removed IDs: <strong>${esc(removed)}</strong>
          </span>
        </div>

        <div class="split-2">
          <div class="table-scroll" style="border:1px solid var(--border-hairline);">
            <table class="data-table">
              <thead><tr><th>Signal Drift</th><th>Max |Δ|</th><th>RMSE</th><th>Mean Shift</th><th>Peak t</th></tr></thead>
              <tbody>${sigRows || `<tr><td colspan="5" class="mono muted">0 signal drift entries.</td></tr>`}</tbody>
            </table>
          </div>
          <div class="table-scroll" style="border:1px solid var(--border-hairline);">
            <table class="data-table">
              <thead><tr><th>STL Margin Delta</th><th>Base</th><th>Cand</th><th>Δ Margin</th><th>Status</th></tr></thead>
              <tbody>${stlRows || `<tr><td colspan="5" class="mono muted">0 assertion deltas.</td></tr>`}</tbody>
            </table>
          </div>
        </div>
      </div>
    `;
  }

  // Bind controls
  root.querySelector("#stl-run-suite-btn").addEventListener("click", () => {
    const dt = Number(root.querySelector("#stl-dt-ms").value) || 10;
    try {
      const rep = state.engine.runStlSuite(editor.value, dt);
      state.fbtSource = editor.value;
      state.suiteReport = rep;
      renderVerdicts();
      emit("strip-refresh");
      emit("data-updated");
      notify(
        `STL suite: ${rep.passed} PASS, ${rep.failed} FAIL across ${fmtInt(rep.frame_count)} frames.`,
        rep.failed > 0 ? "warn" : "ok"
      );
    } catch (err) {
      notify(`STL parse/eval error: ${err}`, "err");
    }
  });

  root.querySelector("#stl-inline-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const formula = root.querySelector("#stl-inline-input").value.trim();
    const dt = Number(root.querySelector("#stl-dt-ms").value) || 10;
    if (!formula) return;
    try {
      const res = state.engine.evalSingleStl(formula, dt);
      state.lastSingleStl = res;
      const outEl = root.querySelector("#stl-inline-result");
      outEl.textContent =
        `${String(res.outcome).toUpperCase()} · robustness = ${fmtSigned(res.robustness, 4)} · eval = ${res.eval_time_us} µs (${res.sample_count} grid pts)\n` +
        `Worst time: ${res.worst_time_ns != null ? fmtSec(res.worst_time_ns, 4) : "—"} · Violations: ${res.violations.length}\n` +
        (res.violations[0] ? `First blame: ${res.violations[0].blame}` : "0 violation intervals across active trace.");
      notify(`Formula ${String(res.outcome).toUpperCase()} (margin ${fmtSigned(res.robustness, 3)}).`, res.outcome === "pass" ? "ok" : "warn");
    } catch (err) {
      root.querySelector("#stl-inline-result").textContent = `Parse/Eval error: ${err}`;
      notify(`STL formula error: ${err}`, "err");
    }
  });

  root.querySelectorAll("button[data-export-report]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const kind = btn.dataset.exportReport;
      const meta = REPORT_EXPORTS.find((r) => r.kind === kind);
      if (meta?.pro && !hasFeature("ci_reports")) {
        actions?.openLicenseModal(
          "pro",
          `${meta.label} compliance exports unlock with Pro ($490/yr or $1,290 perpetual — 1-seat CLI & browser) or Team ($1,990/yr · 5 seats + Hosted Hub). Markdown Summary export is free.`
        );
        return;
      }
      try {
        const text = state.engine.exportReport(kind);
        const filename = `fieldbench_stl_report.${meta?.ext || kind}`;
        downloadText(filename, text, meta?.mime || "text/plain");
        notify(`Downloaded ${filename} (${fmtInt(text.length)} chars).`, "ok");
      } catch (err) {
        notify(`Report export error: ${err}`, "err");
      }
    });
  });

  root.querySelector("#stl-set-baseline-btn").addEventListener("click", () => {
    try {
      const res = state.engine.setCurrentAsBaseline();
      baselineMeta.textContent = `Baseline pinned: ${fmtInt(res.baseline_frames)} frames (${(Number(res.duration_ns) / 1e9).toFixed(2)}s)`;
      notify(`Pinned current trace (${fmtInt(res.baseline_frames)} frames) as regression baseline.`, "ok");
    } catch (err) {
      notify(`Set baseline failed: ${err}`, "err");
    }
  });

  root.querySelector("#stl-run-diff-btn").addEventListener("click", () => {
    try {
      const res = state.engine.diffAgainstBaseline();
      state.lastDiffReport = res;
      renderDiff(res);
      notify(
        res.has_regressions ? "Regression diff found safety margin or timing regressions." : "Regression diff clean: 0 regressions.",
        res.has_regressions ? "warn" : "ok"
      );
    } catch (err) {
      diffContainer.innerHTML = `<div class="mono text-fail">${esc(String(err))}</div>`;
      notify(`Diff error: ${err}`, "err");
    }
  });

  on("data-updated", () => {
    if (state.activeTab === "stl") renderVerdicts();
  });
  on("tab-changed", (tab) => {
    if (tab === "stl") renderVerdicts();
  });
}
