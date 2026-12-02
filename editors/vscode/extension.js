"use strict";

const { execFile } = require("child_process");
const path = require("path");

let vscode;
try {
  vscode = require("vscode");
} catch {
  // Allows pure helper functions to be imported in unit tests outside the VS Code host.
  vscode = null;
}

/**
 * Parse raw JSON emitted by `fieldbench schema lint --json`.
 * Accepts either a bare array of LintFinding or `{ findings: [...] }`.
 */
function parseLintOutput(stdout) {
  const parsed = JSON.parse(stdout);
  if (Array.isArray(parsed)) {
    return parsed;
  }
  if (parsed && Array.isArray(parsed.findings)) {
    return parsed.findings;
  }
  return [];
}

/**
 * Locate the best-matching 0-based line number inside a DBC text buffer for a LintFinding.
 */
function locateDbcLine(text, finding) {
  const lines = text.split(/\r?\n/);
  let messageLine = -1;

  if (finding.message_name || finding.message_id != null) {
    const idDec = finding.message_id != null ? String(finding.message_id) : null;
    const idExt = finding.message_id != null ? String((finding.message_id | 0x80000000) >>> 0) : null;

    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      if (!/^\s*BO_\s+/.test(line)) {
        continue;
      }
      const nameMatch = finding.message_name && new RegExp(`\\b${escapeRegExp(finding.message_name)}\\s*:`).test(line);
      const idMatch =
        idDec &&
        (new RegExp(`^\\s*BO_\\s+(?:${idDec}|${idExt})\\b`).test(line));
      if (nameMatch || idMatch) {
        messageLine = i;
        break;
      }
    }
  }

  if (finding.signal_name) {
    const sigRe = new RegExp(`^\\s*SG_\\s+${escapeRegExp(finding.signal_name)}\\b`);
    const startIdx = messageLine >= 0 ? messageLine + 1 : 0;
    for (let i = startIdx; i < lines.length; i += 1) {
      if (messageLine >= 0 && /^\s*BO_\s+/.test(lines[i])) {
        break;
      }
      if (sigRe.test(lines[i])) {
        return i;
      }
    }
  }

  return messageLine >= 0 ? messageLine : 0;
}

/**
 * Locate an `assert "<name>"` line inside an `.fbt` file.
 */
function locateFbtAssertionLine(text, assertionName) {
  const lines = text.split(/\r?\n/);
  const needle = `assert "${assertionName}"`;
  for (let i = 0; i < lines.length; i += 1) {
    if (lines[i].includes(needle)) {
      return i;
    }
  }
  return 0;
}

function escapeRegExp(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function getCliPath() {
  if (!vscode) {
    return "fieldbench";
  }
  const cfg = vscode.workspace.getConfiguration("fieldbench");
  return cfg.get("cliPath", "fieldbench") || "fieldbench";
}

function runFieldbench(args, cwd) {
  return new Promise((resolve, reject) => {
    execFile(
      getCliPath(),
      args,
      { cwd, maxBuffer: 16 * 1024 * 1024 },
      (err, stdout, stderr) => {
        if (err) {
          if (err.code === "ENOENT") {
            reject(
              new Error(
                `Fieldbench CLI binary not found ('${getCliPath()}'). Set fieldbench.cliPath in settings.`
              )
            );
            return;
          }
          // Some CLI subcommands exit non-zero when lint errors or failed assertions occur
          // while still emitting structured JSON on stdout.
          if (stdout && stdout.trim().startsWith("{") || stdout && stdout.trim().startsWith("[")) {
            resolve({ stdout, stderr, exitCode: err.code || 1 });
            return;
          }
          reject(new Error((stderr || err.message || "fieldbench failed").trim()));
          return;
        }
        resolve({ stdout, stderr, exitCode: 0 });
      }
    );
  });
}

function severityToVsCode(severity) {
  switch (severity) {
    case "error":
      return vscode.DiagnosticSeverity.Error;
    case "warning":
      return vscode.DiagnosticSeverity.Warning;
    default:
      return vscode.DiagnosticSeverity.Information;
  }
}

async function lintDocument(document, diagnostics, output) {
  if (!document || document.isUntitled) {
    return;
  }
  const ext = path.extname(document.fileName).toLowerCase();
  if (![".dbc", ".kcd", ".sym", ".arxml", ".ldf", ".odx"].includes(ext)) {
    return;
  }

  const cwd = path.dirname(document.fileName);
  try {
    const { stdout } = await runFieldbench(
      ["schema", "lint", document.fileName, "--json"],
      cwd
    );
    const findings = parseLintOutput(stdout);
    const text = document.getText();
    const diags = findings.map((f) => {
      const lineIdx = locateDbcLine(text, f);
      const lineObj = document.lineAt(Math.min(lineIdx, Math.max(0, document.lineCount - 1)));
      const range = lineObj.range;
      const msg = f.detail && f.detail !== f.summary ? `${f.summary} — ${f.detail}` : f.summary;
      const d = new vscode.Diagnostic(range, msg, severityToVsCode(f.severity));
      d.code = f.code;
      d.source = "fieldbench";
      return d;
    });
    diagnostics.set(document.uri, diags);
    output.appendLine(
      `[lint] ${path.basename(document.fileName)}: ${diags.length} finding(s)`
    );
  } catch (err) {
    output.appendLine(`[lint error] ${err.message}`);
    vscode.window.showWarningMessage(`Fieldbench lint failed: ${err.message}`);
  }
}

async function runAssertionsCommand(diagnostics, output) {
  const editor = vscode.window.activeTextEditor;
  if (!editor || path.extname(editor.document.fileName).toLowerCase() !== ".fbt") {
    vscode.window.showInformationMessage("Open an .fbt STL assertion suite file to run assertions.");
    return;
  }

  const fbtPath = editor.document.fileName;
  const cwd = path.dirname(fbtPath);

  const tracePick = await vscode.window.showOpenDialog({
    canSelectMany: false,
    openLabel: "Select Bus Trace",
    filters: {
      "Bus Traces": ["blf", "asc", "mf4", "trc", "log", "pcapng", "csv", "jsonl"],
    },
  });
  if (!tracePick || tracePick.length === 0) {
    return;
  }
  const tracePath = tracePick[0].fsPath;

  let schemaPath = vscode.workspace.getConfiguration("fieldbench").get("defaultSchema", "");
  if (!schemaPath) {
    const schemaPick = await vscode.window.showOpenDialog({
      canSelectMany: false,
      openLabel: "Select Bus Schema (DBC/ARXML/KCD/SYM)",
      filters: {
        "Bus Schemas": ["dbc", "arxml", "kcd", "sym", "json"],
      },
    });
    if (schemaPick && schemaPick.length > 0) {
      schemaPath = schemaPick[0].fsPath;
    }
  }

  const args = ["assert", "run", tracePath, "--suite", fbtPath, "--json"];
  if (schemaPath) {
    args.push("--schema", schemaPath);
  }

  output.show(true);
  output.appendLine(`[assert] running ${path.basename(fbtPath)} on ${path.basename(tracePath)}...`);

  try {
    const { stdout } = await runFieldbench(args, cwd);
    const report = JSON.parse(stdout);
    const text = editor.document.getText();
    const diags = [];

    output.appendLine(
      `[assert] ${report.suite_name}: ${report.passed} PASS · ${report.failed} FAIL · ${report.inconclusive} INCONCLUSIVE (${report.frame_count} frames, ${report.total_eval_us} us)`
    );

    for (const v of report.verdicts || []) {
      const unit = v.unit ? ` ${v.unit}` : "";
      const sign = v.robustness >= 0 ? "+" : "";
      output.appendLine(
        `  ${v.outcome.toUpperCase()} · ${v.name} · margin ${sign}${Number(v.robustness).toFixed(3)}${unit}`
      );
      if (v.outcome !== "pass") {
        const lineIdx = locateFbtAssertionLine(text, v.name);
        const lineObj = editor.document.lineAt(Math.min(lineIdx, Math.max(0, editor.document.lineCount - 1)));
        const blame =
          v.violations && v.violations.length > 0
            ? v.violations[0].blame
            : `robustness ${sign}${Number(v.robustness).toFixed(3)}${unit}`;
        const d = new vscode.Diagnostic(
          lineObj.range,
          `${v.outcome.toUpperCase()}: ${blame}`,
          v.outcome === "fail"
            ? vscode.DiagnosticSeverity.Error
            : vscode.DiagnosticSeverity.Warning
        );
        d.source = "fieldbench-stl";
        diags.push(d);
      }
    }
    diagnostics.set(editor.document.uri, diags);
  } catch (err) {
    output.appendLine(`[assert error] ${err.message}`);
    vscode.window.showErrorMessage(`Fieldbench assertions failed: ${err.message}`);
  }
}

async function transpileCaplCommand(diagnostics, output) {
  const editor = vscode.window.activeTextEditor;
  let caplPath = editor && editor.document.fileName.toLowerCase().endsWith(".can")
    ? editor.document.fileName
    : null;

  if (!caplPath) {
    const picked = await vscode.window.showOpenDialog({
      canSelectMany: false,
      openLabel: "Select Vector CAPL (.can) Script",
      filters: { "Vector CAPL": ["can", "cin"] },
    });
    if (!picked || picked.length === 0) {
      return;
    }
    caplPath = picked[0].fsPath;
  }

  output.show(true);
  output.appendLine(`[capl] transpiling ${path.basename(caplPath)} -> FBS...`);

  try {
    const { stdout } = await runFieldbench(
      ["sim", "transpile-capl", caplPath, "--json"],
      path.dirname(caplPath)
    );
    const report = JSON.parse(stdout);
    const fbsDoc = await vscode.workspace.openTextDocument({
      language: "fbs",
      content: report.fbs_source || "",
    });
    await vscode.window.showTextDocument(fbsDoc, vscode.ViewColumn.Beside);

    output.appendLine(
      `[capl] translated ${report.total_constructs_translated} constructs (${report.handlers_translated} handlers, ${report.timers_translated} timers, ${report.warnings.length} warnings)`
    );
    if (editor && editor.document.fileName === caplPath && Array.isArray(report.warnings)) {
      const diags = report.warnings.map((w) => {
        const lineIdx = Math.max(0, Math.min((w.line || 1) - 1, editor.document.lineCount - 1));
        const d = new vscode.Diagnostic(
          editor.document.lineAt(lineIdx).range,
          `${w.construct}: ${w.message}`,
          vscode.DiagnosticSeverity.Warning
        );
        d.source = "fieldbench-capl";
        return d;
      });
      diagnostics.set(editor.document.uri, diags);
    }
  } catch (err) {
    output.appendLine(`[capl error] ${err.message}`);
    vscode.window.showErrorMessage(`CAPL transpilation failed: ${err.message}`);
  }
}

function activate(context) {
  const diagnostics = vscode.languages.createDiagnosticCollection("fieldbench");
  const output = vscode.window.createOutputChannel("Fieldbench");

  const saveSub = vscode.workspace.onDidSaveTextDocument((doc) => {
    const cfg = vscode.workspace.getConfiguration("fieldbench");
    if (cfg.get("lintOnSave", true) && doc.languageId === "dbc") {
      lintDocument(doc, diagnostics, output);
    }
  });

  const lintCmd = vscode.commands.registerCommand("fieldbench.lintSchema", () => {
    const editor = vscode.window.activeTextEditor;
    if (!editor) {
      vscode.window.showInformationMessage("Open a bus schema file (.dbc/.arxml/.kcd/.sym) to lint.");
      return;
    }
    return lintDocument(editor.document, diagnostics, output);
  });

  const assertCmd = vscode.commands.registerCommand("fieldbench.runAssertions", () =>
    runAssertionsCommand(diagnostics, output)
  );

  const caplCmd = vscode.commands.registerCommand("fieldbench.transpileCapl", () =>
    transpileCaplCommand(diagnostics, output)
  );

  context.subscriptions.push(diagnostics, output, saveSub, lintCmd, assertCmd, caplCmd);
}

function deactivate() {}

module.exports = {
  activate,
  deactivate,
  locateDbcLine,
  locateFbtAssertionLine,
  parseLintOutput,
};
