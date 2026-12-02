//! Compliance and CI report generators for Fieldbench assertion suites:
//! - JUnit XML (`to_junit_xml`) for GitHub Actions, GitLab CI, and Jenkins
//! - SARIF 2.1.0 JSON (`to_sarif_json`) for GitHub Code Scanning
//! - Self-contained dark-chassis Fieldbench interactive HTML report (`to_html_report`)
//!   with inline SVG oscilloscope waveforms and red violation-band overlays
//! - GitHub / CLI Markdown summary (`to_markdown_summary`)

use crate::stl_parser::parse_stl_detailed;
use fb_core::{
    AssertionOutcome, AssertionSuiteReport, AssertionVerdict, FIELDBENCH_VERSION, SignalSeries,
    ViolationInterval,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Escape text/attribute values safely for XML 1.0, stripping disallowed control characters.
fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' | '\n' | '\r' => out.push(ch),
            c if (c as u32) < 0x20 || c == '\u{FFFE}' || c == '\u{FFFF}' => {}
            c => out.push(c),
        }
    }
    out
}

/// Escape text/attribute values safely for HTML5 and inline SVG `<text>` (XSS-safe).
fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Escape Markdown table cells so pipes and newlines cannot break table layout.
fn escape_md_cell(input: &str) -> String {
    input
        .replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace(['\r', '\n'], " ")
}

fn format_time_s(ns: u64) -> String {
    format!("{:.3}s", (ns as f64) / 1_000_000_000.0)
}

fn format_robustness(rho: f64, unit: Option<&str>) -> String {
    match unit {
        Some(u) if !u.is_empty() => format!("{rho:+.4} {u}"),
        _ => format!("{rho:+.4}"),
    }
}

/// Generate a well-formed JUnit XML 1.0 compliance report for CI test ingestion.
pub fn to_junit_xml(report: &AssertionSuiteReport) -> String {
    let total_tests = report.verdicts.len();
    let total_time_s = (report.total_eval_us as f64) / 1_000_000.0;
    let trace_dur_ms = (report.trace_duration_ns as f64) / 1_000_000.0;

    let mut xml = String::with_capacity(1024 + total_tests * 384);
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let _ = writeln!(
        xml,
        "<testsuites name=\"{}\" tests=\"{}\" failures=\"{}\" errors=\"0\" skipped=\"{}\" time=\"{:.6}\">",
        escape_xml(&report.suite_name),
        total_tests,
        report.failed,
        report.inconclusive,
        total_time_s
    );
    let _ = writeln!(
        xml,
        "  <testsuite name=\"{}\" tests=\"{}\" failures=\"{}\" errors=\"0\" skipped=\"{}\" time=\"{:.6}\" timestamp=\"{}\">",
        escape_xml(&report.suite_name),
        total_tests,
        report.failed,
        report.inconclusive,
        total_time_s,
        escape_xml(&report.generated_at)
    );
    xml.push_str("    <properties>\n");
    let _ = writeln!(
        xml,
        "      <property name=\"fieldbench.version\" value=\"{}\"/>",
        escape_xml(FIELDBENCH_VERSION)
    );
    let _ = writeln!(
        xml,
        "      <property name=\"trace.duration_ms\" value=\"{trace_dur_ms:.3}\"/>"
    );
    let _ = writeln!(
        xml,
        "      <property name=\"trace.frame_count\" value=\"{}\"/>",
        report.frame_count
    );
    xml.push_str("    </properties>\n");

    for v in &report.verdicts {
        let tc_time_s = (v.eval_time_us as f64) / 1_000_000.0;
        let _ = writeln!(
            xml,
            "    <testcase classname=\"fieldbench.stl\" name=\"{}\" time=\"{:.6}\">",
            escape_xml(&v.name),
            tc_time_s
        );
        match v.outcome {
            AssertionOutcome::Fail => {
                let primary_blame = v
                    .violations
                    .first()
                    .map(|iv| iv.blame.as_str())
                    .unwrap_or("STL robustness negative");
                let msg = format!(
                    "margin {} | {}",
                    format_robustness(v.robustness, v.unit.as_deref()),
                    primary_blame
                );
                let mut body = format!(
                    "Formula: {}\nRobustness: {}\nSamples: {}\n",
                    v.formula,
                    format_robustness(v.robustness, v.unit.as_deref()),
                    v.sample_count
                );
                if let Some(wt) = v.worst_time_ns {
                    let _ = writeln!(body, "Worst time: {} ({} ns)", format_time_s(wt), wt);
                }
                for (idx, iv) in v.violations.iter().enumerate() {
                    let _ = writeln!(
                        body,
                        "Violation #{}: [{} .. {}] min_rho={:+.4} worst_t={} | {}",
                        idx + 1,
                        format_time_s(iv.start_ns),
                        format_time_s(iv.end_ns),
                        iv.min_robustness,
                        format_time_s(iv.worst_time_ns),
                        iv.blame
                    );
                }
                let _ = writeln!(
                    xml,
                    "      <failure type=\"StlViolation\" message=\"{}\">{}</failure>",
                    escape_xml(&msg),
                    escape_xml(&body)
                );
            }
            AssertionOutcome::Inconclusive => {
                let reason = if v.description.is_empty() {
                    "Inconclusive STL evaluation (missing signal or empty trace)"
                } else {
                    v.description.as_str()
                };
                let _ = writeln!(xml, "      <skipped message=\"{}\"/>", escape_xml(reason));
            }
            AssertionOutcome::Pass => {}
        }
        let sys_out = format!(
            "{:?} | margin {} | {} violations | {} samples | formula: {}",
            v.outcome,
            format_robustness(v.robustness, v.unit.as_deref()),
            v.violations.len(),
            v.sample_count,
            v.formula
        );
        let _ = writeln!(
            xml,
            "      <system-out>{}</system-out>",
            escape_xml(&sys_out)
        );
        xml.push_str("    </testcase>\n");
    }

    xml.push_str("  </testsuite>\n");
    xml.push_str("</testsuites>\n");
    xml
}

/// Generate a valid SARIF 2.1.0 JSON report for GitHub Code Scanning / static analysis pipelines.
pub fn to_sarif_json(report: &AssertionSuiteReport) -> String {
    let mut rules: Vec<Value> = Vec::with_capacity(report.verdicts.len());
    let mut results: Vec<Value> = Vec::new();

    for (idx, v) in report.verdicts.iter().enumerate() {
        let rule_id = format!("FB-STL-{:03}", idx + 1);
        let full_desc = if v.description.is_empty() {
            format!("STL Formula: {}", v.formula)
        } else {
            format!("{} | Formula: {}", v.description, v.formula)
        };
        rules.push(json!({
            "id": rule_id,
            "name": v.name,
            "shortDescription": { "text": v.name },
            "fullDescription": { "text": full_desc },
            "defaultConfiguration": { "level": "error" },
            "properties": {
                "formula": v.formula,
                "unit": v.unit,
                "tags": ["fieldbench", "stl", "automotive-bus"]
            }
        }));

        if v.outcome != AssertionOutcome::Pass {
            let level = match v.outcome {
                AssertionOutcome::Fail => "error",
                AssertionOutcome::Inconclusive => "warning",
                AssertionOutcome::Pass => "note",
            };
            let primary_blame = v
                .violations
                .first()
                .map(|iv| iv.blame.as_str())
                .unwrap_or_else(|| {
                    if v.description.is_empty() {
                        "assertion did not pass"
                    } else {
                        v.description.as_str()
                    }
                });
            let worst_t_str = v
                .worst_time_ns
                .map(format_time_s)
                .unwrap_or_else(|| "n/a".to_string());
            let message_text = format!(
                "[{}] margin={} at t={}: {}",
                v.name,
                format_robustness(v.robustness, v.unit.as_deref()),
                worst_t_str,
                primary_blame
            );

            results.push(json!({
                "ruleId": rule_id,
                "ruleIndex": idx,
                "level": level,
                "message": { "text": message_text },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": format!("{}.fbt", sanitize_uri_slug(&report.suite_name))
                            },
                            "region": {
                                "startLine": idx + 1
                            }
                        },
                        "logicalLocations": [
                            {
                                "name": v.name,
                                "fullyQualifiedName": format!("{}::{}", report.suite_name, v.name),
                                "kind": "assertion"
                            }
                        ]
                    }
                ],
                "properties": {
                    "outcome": v.outcome,
                    "robustness": v.robustness,
                    "unit": v.unit,
                    "worst_time_ns": v.worst_time_ns,
                    "violation_count": v.violations.len(),
                    "violations": v.violations,
                    "formula": v.formula
                }
            }));
        }
    }

    let doc = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Fieldbench STL Engine",
                        "version": FIELDBENCH_VERSION,
                        "informationUri": "https://fieldbench.dev",
                        "rules": rules
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": report.failed == 0,
                        "endTimeUtc": report.generated_at
                    }
                ],
                "results": results,
                "properties": {
                    "suite_name": report.suite_name,
                    "trace_duration_ns": report.trace_duration_ns,
                    "frame_count": report.frame_count,
                    "passed": report.passed,
                    "failed": report.failed,
                    "inconclusive": report.inconclusive,
                    "total_eval_us": report.total_eval_us
                }
            }
        ]
    });

    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_string())
}

fn sanitize_uri_slug(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else if ch.is_whitespace() || ch == '/' {
            out.push('-');
        }
    }
    if out.is_empty() {
        "suite".to_string()
    } else {
        out
    }
}

/// Generate a self-contained dark-chassis Fieldbench interactive HTML compliance report
/// with KPI strip, filterable verdict table, blame diagnostics, and inline SVG oscilloscope
/// waveforms shaded with red violation bands.
pub fn to_html_report(
    report: &AssertionSuiteReport,
    series: &BTreeMap<String, SignalSeries>,
) -> String {
    let overall_pass = report.failed == 0 && report.inconclusive == 0 && report.passed > 0;
    let status_label = if overall_pass {
        "PASS"
    } else if report.failed > 0 {
        "FAIL"
    } else {
        "INCONCLUSIVE"
    };
    let status_class = if overall_pass {
        "badge-pass"
    } else if report.failed > 0 {
        "badge-fail"
    } else {
        "badge-inc"
    };

    let (trace_start_ns, trace_end_ns) = infer_time_bounds(report, series);

    let mut html = String::with_capacity(16_384);
    html.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    html.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    let _ = writeln!(
        html,
        "<title>Fieldbench Compliance Report · {}</title>",
        escape_html(&report.suite_name)
    );
    html.push_str(HTML_REPORT_STYLE);
    html.push_str("</head>\n<body>\n");

    // Instrument header strip
    html.push_str("<header class=\"bus-strip\">\n");
    let _ = writeln!(
        html,
        "  <div class=\"strip-left\"><span class=\"brand\">FIELDBENCH</span><span class=\"sep\">·</span><span class=\"mono\">STL COMPLIANCE</span><span class=\"sep\">·</span><span>{}</span></div>",
        escape_html(&report.suite_name)
    );
    let _ = writeln!(
        html,
        "  <div class=\"strip-right mono\"><span>DUR {}</span><span class=\"sep\">·</span><span>{} FRAMES</span><span class=\"sep\">·</span><span class=\"badge {}\">{}</span></div>",
        format_time_s(report.trace_duration_ns),
        report.frame_count,
        status_class,
        status_label
    );
    html.push_str("</header>\n<main class=\"container\">\n");

    // KPI Grid
    html.push_str("<section class=\"kpi-grid\">\n");
    write_kpi(
        &mut html,
        "TOTAL ASSERTIONS",
        &report.verdicts.len().to_string(),
        "kpi-neutral",
    );
    write_kpi(&mut html, "PASSED", &report.passed.to_string(), "kpi-pass");
    write_kpi(
        &mut html,
        "FAILED",
        &report.failed.to_string(),
        if report.failed > 0 {
            "kpi-fail"
        } else {
            "kpi-neutral"
        },
    );
    write_kpi(
        &mut html,
        "INCONCLUSIVE",
        &report.inconclusive.to_string(),
        if report.inconclusive > 0 {
            "kpi-warn"
        } else {
            "kpi-neutral"
        },
    );
    write_kpi(
        &mut html,
        "TRACE DURATION",
        &format_time_s(report.trace_duration_ns),
        "kpi-neutral",
    );
    write_kpi(
        &mut html,
        "EVAL TIME",
        &format!("{:.2} ms", (report.total_eval_us as f64) / 1000.0),
        "kpi-neutral",
    );
    html.push_str("</section>\n");

    // Interactive filter controls
    html.push_str(
        "<section class=\"toolbar\">\n\
         <div class=\"filter-group\">\n\
           <button class=\"filter-btn active\" data-filter=\"all\">All</button>\n\
           <button class=\"filter-btn\" data-filter=\"fail\">Failed</button>\n\
           <button class=\"filter-btn\" data-filter=\"pass\">Passed</button>\n\
           <button class=\"filter-btn\" data-filter=\"inconclusive\">Inconclusive</button>\n\
         </div>\n\
         <input id=\"searchBox\" class=\"search-input mono\" type=\"search\" placeholder=\"Filter assertions or formulas...\" aria-label=\"Filter assertions\">\n\
         </section>\n",
    );

    // Verdict Table
    html.push_str("<section class=\"panel\">\n<h2 class=\"panel-title\">ASSERTION VERDICTS</h2>\n<div class=\"table-wrap\">\n<table class=\"verdict-table\">\n<thead><tr>\n<th>STATUS</th><th>ASSERTION</th><th>ROBUSTNESS</th><th>WORST TIME</th><th>VIOLATIONS</th><th>FORMULA &amp; BLAME</th>\n</tr></thead>\n<tbody id=\"verdictBody\">\n");

    for (idx, v) in report.verdicts.iter().enumerate() {
        let (oc_str, oc_cls, oc_data) = match v.outcome {
            AssertionOutcome::Pass => ("PASS", "badge-pass", "pass"),
            AssertionOutcome::Fail => ("FAIL", "badge-fail", "fail"),
            AssertionOutcome::Inconclusive => ("INCONC", "badge-inc", "inconclusive"),
        };
        let worst_str = v
            .worst_time_ns
            .map(format_time_s)
            .unwrap_or_else(|| "—".to_string());
        let rho_str = format_robustness(v.robustness, v.unit.as_deref());
        let rho_cls = match v.outcome {
            AssertionOutcome::Pass => "rho-pass",
            AssertionOutcome::Fail => "rho-fail",
            AssertionOutcome::Inconclusive => "rho-inc",
        };
        let _ = writeln!(
            html,
            "<tr class=\"verdict-row\" data-outcome=\"{oc_data}\" data-idx=\"{idx}\">"
        );
        let _ = writeln!(
            html,
            "  <td><span class=\"badge {oc_cls}\">{oc_str}</span></td>"
        );
        let _ = writeln!(
            html,
            "  <td><div class=\"assert-name\">{}</div>{}</td>",
            escape_html(&v.name),
            if v.description.is_empty() {
                String::new()
            } else {
                format!(
                    "<div class=\"assert-desc\">{}</div>",
                    escape_html(&v.description)
                )
            }
        );
        let _ = writeln!(
            html,
            "  <td class=\"mono {rho_cls}\">{}</td>",
            escape_html(&rho_str)
        );
        let _ = writeln!(html, "  <td class=\"mono muted\">{worst_str}</td>");
        let _ = writeln!(html, "  <td class=\"mono\">{}</td>", v.violations.len());
        html.push_str("  <td>");
        let _ = writeln!(
            html,
            "<code class=\"formula-code\">{}</code>",
            escape_html(&v.formula)
        );
        if !v.violations.is_empty() {
            html.push_str("<ul class=\"blame-list\">");
            for iv in v.violations.iter().take(5) {
                let _ = writeln!(
                    html,
                    "<li><span class=\"mono rose\">[{}..{}]</span> <span class=\"mono\">min={:+.4}</span> · {}</li>",
                    format_time_s(iv.start_ns),
                    format_time_s(iv.end_ns),
                    iv.min_robustness,
                    escape_html(&iv.blame)
                );
            }
            if v.violations.len() > 5 {
                let _ = writeln!(
                    html,
                    "<li class=\"muted\">… {} additional violation intervals omitted</li>",
                    v.violations.len() - 5
                );
            }
            html.push_str("</ul>");
        }
        html.push_str("</td>\n</tr>\n");
    }

    html.push_str("</tbody>\n</table>\n</div>\n</section>\n");

    // Waveform & Violation Band Plots
    html.push_str("<section class=\"panel\">\n<h2 class=\"panel-title\">WAVEFORMS &amp; VIOLATION BANDS</h2>\n<div class=\"plots-grid\">\n");
    let mut rendered_plots = 0usize;
    for v in &report.verdicts {
        let matched = find_verdict_series(v, series);
        if !matched.is_empty() {
            for sig in matched.into_iter().take(1) {
                html.push_str(&render_waveform_card(
                    v,
                    Some(sig),
                    trace_start_ns,
                    trace_end_ns,
                ));
                rendered_plots += 1;
            }
        } else if !v.violations.is_empty() {
            html.push_str(&render_waveform_card(v, None, trace_start_ns, trace_end_ns));
            rendered_plots += 1;
        }
    }
    if rendered_plots == 0 {
        // Render up to 4 available signals or a timeline bar so every report has visual telemetry.
        if !series.is_empty() {
            for sig in series.values().take(4) {
                html.push_str(&render_standalone_signal_card(
                    sig,
                    trace_start_ns,
                    trace_end_ns,
                ));
            }
        } else {
            html.push_str(&render_empty_timeline_svg(trace_start_ns, trace_end_ns));
        }
    }
    html.push_str("</div>\n</section>\n");

    let _ = writeln!(
        html,
        "<footer class=\"footer mono muted\">Generated by Fieldbench v{} · {} · deterministic self-contained compliance artifact</footer>",
        escape_html(FIELDBENCH_VERSION),
        escape_html(&report.generated_at)
    );
    html.push_str("</main>\n");
    html.push_str(HTML_REPORT_SCRIPT);
    html.push_str("</body>\n</html>\n");
    html
}

fn write_kpi(html: &mut String, label: &str, value: &str, cls: &str) {
    let _ = writeln!(
        html,
        "  <div class=\"kpi-card {cls}\"><div class=\"kpi-label mono\">{label}</div><div class=\"kpi-value mono\">{}</div></div>",
        escape_html(value)
    );
}

fn infer_time_bounds(
    report: &AssertionSuiteReport,
    series: &BTreeMap<String, SignalSeries>,
) -> (u64, u64) {
    let mut min_t = u64::MAX;
    let mut max_t = 0u64;
    for s in series.values() {
        if let (Some(&a), Some(&b)) = (s.timestamps_ns.first(), s.timestamps_ns.last()) {
            min_t = min_t.min(a);
            max_t = max_t.max(b);
        }
    }
    for v in &report.verdicts {
        for iv in &v.violations {
            min_t = min_t.min(iv.start_ns);
            max_t = max_t.max(iv.end_ns);
        }
    }
    if min_t == u64::MAX {
        (0, report.trace_duration_ns.max(1_000_000))
    } else if max_t <= min_t {
        (
            min_t,
            min_t.saturating_add(report.trace_duration_ns.max(1_000_000)),
        )
    } else {
        (min_t, max_t)
    }
}

fn find_verdict_series<'a>(
    verdict: &AssertionVerdict,
    series: &'a BTreeMap<String, SignalSeries>,
) -> Vec<&'a SignalSeries> {
    let mut out = Vec::new();
    let Ok(ast) = parse_stl_detailed(&verdict.formula) else {
        return out;
    };
    for path in ast.referenced_signals() {
        if let Some(s) = series.get(&path) {
            out.push(s);
            continue;
        }
        let suffix = format!(".{path}");
        if let Some((_, s)) = series.iter().find(|(k, _)| k.ends_with(&suffix)) {
            out.push(s);
        }
    }
    out
}

fn render_waveform_card(
    verdict: &AssertionVerdict,
    sig: Option<&SignalSeries>,
    t0: u64,
    t1: u64,
) -> String {
    let badge_cls = match verdict.outcome {
        AssertionOutcome::Pass => "badge-pass",
        AssertionOutcome::Fail => "badge-fail",
        AssertionOutcome::Inconclusive => "badge-inc",
    };
    let badge_txt = match verdict.outcome {
        AssertionOutcome::Pass => "PASS",
        AssertionOutcome::Fail => "FAIL",
        AssertionOutcome::Inconclusive => "INCONC",
    };
    let subtitle = sig
        .map(|s| {
            if s.unit.is_empty() {
                s.path.clone()
            } else {
                format!("{} ({})", s.path, s.unit)
            }
        })
        .unwrap_or_else(|| "Violation Timeline".to_string());

    let svg = render_oscilloscope_svg(sig, &verdict.violations, verdict.worst_time_ns, t0, t1);
    format!(
        "<article class=\"plot-card\">\n\
         <div class=\"plot-head\">\n\
           <div><span class=\"badge {badge_cls}\">{badge_txt}</span> <span class=\"assert-name\">{}</span></div>\n\
           <div class=\"mono muted\">{} · margin {}</div>\n\
         </div>\n\
         {svg}\n\
         </article>\n",
        escape_html(&verdict.name),
        escape_html(&subtitle),
        escape_html(&format_robustness(
            verdict.robustness,
            verdict.unit.as_deref()
        ))
    )
}

fn render_standalone_signal_card(sig: &SignalSeries, t0: u64, t1: u64) -> String {
    let svg = render_oscilloscope_svg(Some(sig), &[], None, t0, t1);
    format!(
        "<article class=\"plot-card\">\n\
         <div class=\"plot-head\">\n\
           <div class=\"assert-name\">{}</div>\n\
           <div class=\"mono muted\">{} samples</div>\n\
         </div>\n\
         {svg}\n\
         </article>\n",
        escape_html(&sig.path),
        sig.len()
    )
}

fn render_empty_timeline_svg(t0: u64, t1: u64) -> String {
    render_oscilloscope_svg(None, &[], None, t0, t1)
}

fn render_oscilloscope_svg(
    sig: Option<&SignalSeries>,
    violations: &[ViolationInterval],
    worst_time_ns: Option<u64>,
    t0: u64,
    t1: u64,
) -> String {
    let w = 760.0f64;
    let h = 164.0f64;
    let pad_l = 58.0f64;
    let pad_r = 14.0f64;
    let pad_t = 12.0f64;
    let pad_b = 26.0f64;
    let plot_w = w - pad_l - pad_r;
    let plot_h = h - pad_t - pad_b;

    let span = (t1.saturating_sub(t0)).max(1) as f64;
    let map_x = |t: u64| -> f64 {
        let rel = (t.saturating_sub(t0) as f64 / span).clamp(0.0, 1.0);
        pad_l + rel * plot_w
    };

    let mut svg = String::with_capacity(2048);
    let _ = writeln!(
        svg,
        "<svg class=\"scope-svg\" viewBox=\"0 0 {w} {h}\" role=\"img\" aria-label=\"Signal waveform plot\">"
    );
    let _ = writeln!(
        svg,
        "  <rect x=\"{pad_l}\" y=\"{pad_t}\" width=\"{plot_w}\" height=\"{plot_h}\" fill=\"#0A0D11\" stroke=\"#2A3441\" stroke-width=\"1\"/>"
    );

    // Graticule grid
    for k in 1..4 {
        let y = pad_t + (k as f64) * plot_h / 4.0;
        let _ = writeln!(
            svg,
            "  <line x1=\"{pad_l}\" y1=\"{y:.1}\" x2=\"{:.1}\" y2=\"{y:.1}\" stroke=\"#1E2631\" stroke-width=\"1\"/>",
            pad_l + plot_w
        );
    }
    for k in 1..5 {
        let x = pad_l + (k as f64) * plot_w / 5.0;
        let _ = writeln!(
            svg,
            "  <line x1=\"{x:.1}\" y1=\"{pad_t}\" x2=\"{x:.1}\" y2=\"{:.1}\" stroke=\"#1E2631\" stroke-width=\"1\"/>",
            pad_t + plot_h
        );
    }

    // Red violation bands
    for iv in violations {
        let x0 = map_x(iv.start_ns);
        let x1 = map_x(iv.end_ns);
        let bw = (x1 - x0).max(3.0);
        let _ = writeln!(
            svg,
            "  <rect x=\"{x0:.2}\" y=\"{pad_t}\" width=\"{bw:.2}\" height=\"{plot_h}\" fill=\"rgba(251,113,133,0.24)\" stroke=\"#FB7185\" stroke-width=\"1\"/>"
        );
    }

    // Signal polyline + Y labels
    if let Some(s) = sig
        && !s.is_empty()
    {
        let mut ymin = f64::INFINITY;
        let mut ymax = f64::NEG_INFINITY;
        for &v in &s.values {
            if v.is_finite() {
                ymin = ymin.min(v);
                ymax = ymax.max(v);
            }
        }
        if !ymin.is_finite() || !ymax.is_finite() {
            ymin = 0.0;
            ymax = 1.0;
        }
        if (ymax - ymin).abs() < 1e-9 {
            ymin -= 1.0;
            ymax += 1.0;
        } else {
            let pad = (ymax - ymin) * 0.08;
            ymin -= pad;
            ymax += pad;
        }
        let y_span = (ymax - ymin).max(1e-9);
        let map_y = |v: f64| -> f64 {
            let norm = ((v - ymin) / y_span).clamp(0.0, 1.0);
            pad_t + (1.0 - norm) * plot_h
        };

        let mut pts = String::new();
        if s.len() <= 350 {
            for i in 0..s.len() {
                let x = map_x(s.timestamps_ns[i]);
                let y = map_y(s.values[i]);
                let _ = write!(pts, "{x:.1},{y:.1} ");
            }
        } else {
            let buckets = s.downsample_minmax(t0, t1, 180);
            for b in buckets {
                let x = map_x(b.start_ns + (b.end_ns - b.start_ns) / 2);
                let _ = write!(
                    pts,
                    "{x:.1},{:.1} {x:.1},{:.1} ",
                    map_y(b.min),
                    map_y(b.max)
                );
            }
        }
        let _ = writeln!(
            svg,
            "  <polyline fill=\"none\" stroke=\"#22D3EE\" stroke-width=\"1.6\" points=\"{}\"/>",
            pts.trim()
        );

        let ymid = 0.5 * (ymin + ymax);
        let _ = writeln!(
            svg,
            "  <text x=\"{:.1}\" y=\"{:.1}\" fill=\"#9AA8B8\" font-size=\"10\" text-anchor=\"end\" font-family=\"monospace\">{ymax:.1}</text>",
            pad_l - 6.0,
            pad_t + 9.0
        );
        let _ = writeln!(
            svg,
            "  <text x=\"{:.1}\" y=\"{:.1}\" fill=\"#9AA8B8\" font-size=\"10\" text-anchor=\"end\" font-family=\"monospace\">{ymid:.1}</text>",
            pad_l - 6.0,
            pad_t + plot_h / 2.0 + 3.0
        );
        let _ = writeln!(
            svg,
            "  <text x=\"{:.1}\" y=\"{:.1}\" fill=\"#9AA8B8\" font-size=\"10\" text-anchor=\"end\" font-family=\"monospace\">{ymin:.1}</text>",
            pad_l - 6.0,
            pad_t + plot_h
        );
    }

    // Worst-time amber trigger cursor
    if let Some(wt) = worst_time_ns {
        let wx = map_x(wt);
        let _ = writeln!(
            svg,
            "  <line x1=\"{wx:.2}\" y1=\"{pad_t}\" x2=\"{wx:.2}\" y2=\"{:.1}\" stroke=\"#F59E0B\" stroke-width=\"1.5\" stroke-dasharray=\"4,3\"/>",
            pad_t + plot_h
        );
    }

    // X-axis time labels
    let t_mid = t0.saturating_add(t1.saturating_sub(t0) / 2);
    let _ = writeln!(
        svg,
        "  <text x=\"{pad_l}\" y=\"{:.1}\" fill=\"#9AA8B8\" font-size=\"10\" font-family=\"monospace\">{}</text>",
        h - 8.0,
        format_time_s(t0)
    );
    let _ = writeln!(
        svg,
        "  <text x=\"{:.1}\" y=\"{:.1}\" fill=\"#9AA8B8\" font-size=\"10\" text-anchor=\"middle\" font-family=\"monospace\">{}</text>",
        pad_l + plot_w / 2.0,
        h - 8.0,
        format_time_s(t_mid)
    );
    let _ = writeln!(
        svg,
        "  <text x=\"{:.1}\" y=\"{:.1}\" fill=\"#9AA8B8\" font-size=\"10\" text-anchor=\"end\" font-family=\"monospace\">{}</text>",
        pad_l + plot_w,
        h - 8.0,
        format_time_s(t1)
    );
    svg.push_str("</svg>");
    svg
}

/// Generate a concise GitHub PR / CLI Markdown summary table for an [`AssertionSuiteReport`].
pub fn to_markdown_summary(report: &AssertionSuiteReport) -> String {
    let status = if report.all_passed() {
        "PASS"
    } else if report.failed > 0 {
        "FAIL"
    } else {
        "INCONCLUSIVE"
    };
    let mut md = String::with_capacity(1024);
    let _ = writeln!(
        md,
        "## Fieldbench STL Compliance — {} ({status})\n",
        report.suite_name
    );
    let _ = writeln!(
        md,
        "**Passed:** `{}` · **Failed:** `{}` · **Inconclusive:** `{}` · **Trace:** `{}` (`{}` frames) · **Eval:** `{:.2} ms`\n",
        report.passed,
        report.failed,
        report.inconclusive,
        format_time_s(report.trace_duration_ns),
        report.frame_count,
        (report.total_eval_us as f64) / 1000.0
    );
    md.push_str("| Status | Assertion | Robustness | Worst Time | Violations | Diagnostics |\n");
    md.push_str("|---|---|---:|---:|---:|---|\n");

    for v in &report.verdicts {
        let badge = match v.outcome {
            AssertionOutcome::Pass => "PASS",
            AssertionOutcome::Fail => "**FAIL**",
            AssertionOutcome::Inconclusive => "INCONCLUSIVE",
        };
        let worst = v
            .worst_time_ns
            .map(format_time_s)
            .unwrap_or_else(|| "—".to_string());
        let diag = if let Some(first) = v.violations.first() {
            first.blame.clone()
        } else if v.outcome == AssertionOutcome::Inconclusive && !v.description.is_empty() {
            v.description.clone()
        } else {
            format!("`{}`", v.formula)
        };
        let _ = writeln!(
            md,
            "| {badge} | {} | `{}` | `{worst}` | {} | {} |",
            escape_md_cell(&v.name),
            escape_md_cell(&format_robustness(v.robustness, v.unit.as_deref())),
            v.violations.len(),
            escape_md_cell(&diag)
        );
    }

    let failing: Vec<&AssertionVerdict> = report
        .verdicts
        .iter()
        .filter(|v| v.outcome == AssertionOutcome::Fail)
        .collect();
    if !failing.is_empty() {
        md.push_str("\n### Failure Details\n\n");
        for v in failing {
            let _ = writeln!(md, "- **{}** (`{}`)", v.name, v.formula);
            for iv in &v.violations {
                let _ = writeln!(
                    md,
                    "  - `[{} .. {}]` min_rho `{:+.4}` at `{}` — {}",
                    format_time_s(iv.start_ns),
                    format_time_s(iv.end_ns),
                    iv.min_robustness,
                    format_time_s(iv.worst_time_ns),
                    iv.blame
                );
            }
        }
    }

    md
}

const HTML_REPORT_STYLE: &str = r#"<style>
:root {
  --chassis: #0D1014;
  --panel: #141920;
  --surface: #1B222C;
  --hairline: #2A3441;
  --ink: #ECF1F6;
  --muted: #9AA8B8;
  --amber: #F59E0B;
  --cyan: #22D3EE;
  --emerald: #34D399;
  --rose: #FB7185;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--chassis);
  color: var(--ink);
  font-family: 'IBM Plex Sans', system-ui, -apple-system, sans-serif;
  font-size: 14px;
  line-height: 1.45;
}
.mono {
  font-family: 'JetBrains Mono', 'IBM Plex Mono', ui-monospace, monospace;
  font-variant-numeric: tabular-nums;
}
.muted { color: var(--muted); }
.rose { color: var(--rose); }
.bus-strip {
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
  padding: 10px 20px;
  background: var(--panel);
  border-bottom: 1px solid var(--hairline);
}
.brand {
  color: var(--amber);
  font-weight: 700;
  letter-spacing: 0.08em;
}
.sep { color: var(--hairline); margin: 0 8px; }
.container {
  max-width: 1280px;
  margin: 0 auto;
  padding: 20px;
}
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
  gap: 12px;
  margin-bottom: 18px;
}
.kpi-card {
  background: var(--panel);
  border: 1px solid var(--hairline);
  padding: 12px 14px;
}
.kpi-label { font-size: 11px; color: var(--muted); letter-spacing: 0.06em; }
.kpi-value { font-size: 22px; font-weight: 700; margin-top: 4px; }
.kpi-pass .kpi-value { color: var(--emerald); }
.kpi-fail .kpi-value { color: var(--rose); }
.kpi-warn .kpi-value { color: var(--amber); }
.toolbar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 10px;
  margin-bottom: 16px;
}
.filter-group { display: flex; gap: 6px; }
.filter-btn {
  background: var(--surface);
  color: var(--ink);
  border: 1px solid var(--hairline);
  padding: 6px 12px;
  cursor: pointer;
  font-size: 12px;
}
.filter-btn.active {
  background: var(--amber);
  color: var(--chassis);
  border-color: var(--amber);
  font-weight: 700;
}
.search-input {
  background: var(--panel);
  color: var(--ink);
  border: 1px solid var(--hairline);
  padding: 6px 10px;
  min-width: 260px;
}
.panel {
  background: var(--panel);
  border: 1px solid var(--hairline);
  margin-bottom: 18px;
  padding: 14px 16px;
}
.panel-title {
  margin: 0 0 12px 0;
  font-size: 12px;
  letter-spacing: 0.08em;
  color: var(--muted);
}
.table-wrap { overflow-x: auto; }
.verdict-table { width: 100%; border-collapse: collapse; }
.verdict-table th, .verdict-table td {
  text-align: left;
  padding: 9px 10px;
  border-bottom: 1px solid var(--hairline);
  vertical-align: top;
}
.verdict-table th {
  font-size: 11px;
  color: var(--muted);
  letter-spacing: 0.06em;
  background: var(--surface);
}
.badge {
  display: inline-block;
  padding: 2px 7px;
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.05em;
  border: 1px solid transparent;
}
.badge-pass { background: rgba(52,211,153,0.14); color: var(--emerald); border-color: var(--emerald); }
.badge-fail { background: rgba(251,113,133,0.14); color: var(--rose); border-color: var(--rose); }
.badge-inc  { background: rgba(245,158,11,0.14); color: var(--amber); border-color: var(--amber); }
.assert-name { font-weight: 600; }
.assert-desc { font-size: 12px; color: var(--muted); margin-top: 2px; }
.rho-pass { color: var(--emerald); }
.rho-fail { color: var(--rose); font-weight: 600; }
.rho-inc  { color: var(--amber); }
.formula-code {
  display: block;
  background: var(--chassis);
  border: 1px solid var(--hairline);
  padding: 4px 8px;
  font-family: 'JetBrains Mono', ui-monospace, monospace;
  font-size: 12px;
  color: var(--cyan);
  word-break: break-word;
}
.blame-list { margin: 6px 0 0 16px; padding: 0; font-size: 12px; }
.blame-list li { margin-bottom: 3px; }
.plots-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(460px, 1fr));
  gap: 14px;
}
.plot-card {
  background: var(--surface);
  border: 1px solid var(--hairline);
  padding: 10px 12px;
}
.plot-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  margin-bottom: 8px;
  font-size: 12px;
}
.scope-svg { width: 100%; height: auto; display: block; }
.footer { text-align: center; padding: 12px 0 24px; font-size: 12px; }
</style>
"#;

const HTML_REPORT_SCRIPT: &str = r#"<script>
(function() {
  var activeFilter = 'all';
  var btns = document.querySelectorAll('.filter-btn');
  var search = document.getElementById('searchBox');
  var rows = document.querySelectorAll('.verdict-row');
  function apply() {
    var q = (search && search.value ? search.value : '').toLowerCase();
    rows.forEach(function(r) {
      var oc = r.getAttribute('data-outcome');
      var txt = (r.textContent || '').toLowerCase();
      var okFilter = (activeFilter === 'all' || oc === activeFilter);
      var okQuery = (!q || txt.indexOf(q) !== -1);
      r.style.display = (okFilter && okQuery) ? '' : 'none';
    });
  }
  btns.forEach(function(b) {
    b.addEventListener('click', function() {
      btns.forEach(function(x) { x.classList.remove('active'); });
      b.classList.add('active');
      activeFilter = b.getAttribute('data-filter');
      apply();
    });
  });
  if (search) search.addEventListener('input', apply);
})();
</script>
"#;
