"""Typed subprocess wrapper for the `fieldbench` CLI binary."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
from typing import Any, Callable, Mapping, Sequence

from .models import (
    AssertionSuiteReport,
    BusDatabaseSummary,
    CaplTranspileReport,
    FlashReport,
    LicenseStatus,
    LintFinding,
    SchedulabilityRow,
    SchemaDiffFinding,
    SimSummary,
    TraceDiffReport,
    TraceStats,
)

SubprocessRunner = Callable[..., subprocess.CompletedProcess[str]]


class FieldbenchError(RuntimeError):
    """Error raised when a `fieldbench` CLI or Hub operation fails."""

    def __init__(
        self,
        message: str,
        *,
        returncode: int | None = None,
        stderr: str = "",
        command: Sequence[str] | None = None,
        status_code: int | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.returncode = returncode
        self.stderr = stderr
        self.command = list(command) if command is not None else None
        self.status_code = status_code


class FieldbenchCli:
    """Ergonomic, zero-dependency Python client wrapping the `fieldbench` CLI binary.

    Every method invokes the CLI with `--json` where structured output is expected,
    parses the JSON response into typed dataclasses, and raises `FieldbenchError`
    on non-zero exit codes, missing binaries, or malformed output.
    """

    def __init__(
        self,
        binary: str | Path = "fieldbench",
        *,
        timeout_s: float | None = 120.0,
        env: Mapping[str, str] | None = None,
        runner: SubprocessRunner | None = None,
    ) -> None:
        self.binary = str(binary)
        self.timeout_s = timeout_s
        self.env = dict(env) if env is not None else None
        self._runner = runner

    def _exec(self, args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        cmd = [self.binary, *args]
        merged_env = None
        if self.env is not None:
            merged_env = os.environ.copy()
            merged_env.update(self.env)
        run_fn = self._runner or subprocess.run
        try:
            proc = run_fn(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout_s,
                env=merged_env,
                check=False,
            )
        except FileNotFoundError as exc:
            raise FieldbenchError(
                f"fieldbench CLI binary not found: {self.binary!r}",
                command=cmd,
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise FieldbenchError(
                f"fieldbench command timed out after {self.timeout_s}s: {' '.join(cmd)}",
                command=cmd,
            ) from exc

        if proc.returncode != 0:
            err_detail = (proc.stderr or proc.stdout or "").strip()
            msg = f"fieldbench exited with code {proc.returncode}"
            if err_detail:
                msg = f"{msg}: {err_detail}"
            raise FieldbenchError(
                msg,
                returncode=proc.returncode,
                stderr=proc.stderr or "",
                command=cmd,
            )
        return proc

    def _run_json(self, args: Sequence[str]) -> Any:
        proc = self._exec(args)
        raw = (proc.stdout or "").strip()
        if not raw:
            raise FieldbenchError(
                f"fieldbench returned empty JSON output for: {' '.join(args)}",
                returncode=proc.returncode,
                stderr=proc.stderr or "",
                command=[self.binary, *args],
            )
        try:
            return json.loads(raw)
        except json.JSONDecodeError as exc:
            raise FieldbenchError(
                f"failed to decode JSON from fieldbench: {exc}",
                returncode=proc.returncode,
                stderr=proc.stderr or "",
                command=[self.binary, *args],
            ) from exc

    # ------------------------------------------------------------------
    # Schema commands (`fb-schema`)
    # ------------------------------------------------------------------

    def schema_summary(self, schema_path: str | Path) -> BusDatabaseSummary:
        """Inspect a DBC/KCD/SYM/ARXML/LDF/ODX file and return a `BusDatabaseSummary`."""
        payload = self._run_json(["schema", "info", str(schema_path), "--json"])
        return BusDatabaseSummary.from_dict(payload)

    def schema_lint(
        self,
        schema_path: str | Path,
        *,
        strict: bool = False,
    ) -> list[LintFinding]:
        """Run static rules `FB001`–`FB015` on a bus database."""
        args = ["schema", "lint", str(schema_path), "--json"]
        if strict:
            args.append("--strict")
        payload = self._run_json(args)
        items = payload.get("findings", payload) if isinstance(payload, Mapping) else payload
        return [LintFinding.from_dict(item) for item in items]

    def schema_schedulability(self, schema_path: str | Path) -> list[SchedulabilityRow]:
        """Compute Tindell-Davis worst-case response times for all cyclic messages."""
        payload = self._run_json(["schema", "schedulability", str(schema_path), "--json"])
        items = payload.get("rows", payload) if isinstance(payload, Mapping) else payload
        return [SchedulabilityRow.from_dict(item) for item in items]

    def schema_convert(
        self,
        input_path: str | Path,
        output_path: str | Path,
        *,
        to_format: str | None = None,
    ) -> Path:
        """Convert between DBC, KCD, SYM, ARXML, LDF, ODX, CDD-JSON, and Fieldbench JSON."""
        args = ["schema", "convert", str(input_path), "-o", str(output_path)]
        if to_format is not None:
            args.extend(["--to", to_format])
        self._exec(args)
        return Path(output_path)

    def schema_diff(
        self,
        baseline_path: str | Path,
        candidate_path: str | Path,
        *,
        fail_on_breaking: bool = False,
    ) -> list[SchemaDiffFinding]:
        """Diff two bus databases and classify breaking wire-level changes."""
        args = ["schema", "diff", str(baseline_path), str(candidate_path), "--json"]
        if fail_on_breaking:
            args.append("--fail-on-breaking")
        payload = self._run_json(args)
        items = payload.get("findings", payload) if isinstance(payload, Mapping) else payload
        return [SchemaDiffFinding.from_dict(item) for item in items]

    # ------------------------------------------------------------------
    # Trace / log commands (`fb-codec`)
    # ------------------------------------------------------------------

    def trace_convert(
        self,
        input_path: str | Path,
        output_path: str | Path,
        *,
        schema_path: str | Path | None = None,
        to_format: str | None = None,
    ) -> Path:
        """Convert trace logs across ASC, BLF, MF4, TRC, Candump, PCAPNG, CSV, and JSONL."""
        args = ["trace", "convert", str(input_path), "-o", str(output_path)]
        if schema_path is not None:
            args.extend(["--schema", str(schema_path)])
        if to_format is not None:
            args.extend(["--to", to_format])
        self._exec(args)
        return Path(output_path)

    def trace_stats(
        self,
        trace_path: str | Path,
        *,
        schema_path: str | Path | None = None,
    ) -> TraceStats:
        """Return frame counts, duration, channel bus load, and CAN ID histogram."""
        args = ["trace", "stats", str(trace_path), "--json"]
        if schema_path is not None:
            args.extend(["--schema", str(schema_path)])
        payload = self._run_json(args)
        return TraceStats.from_dict(payload)

    def trace_diff(
        self,
        baseline_path: str | Path,
        candidate_path: str | Path,
        *,
        schema_path: str | Path | None = None,
        suite_path: str | Path | None = None,
    ) -> TraceDiffReport:
        """Compare two traces for signal RMSE, timing/jitter drift, and STL margin deltas."""
        args = ["trace", "diff", str(baseline_path), str(candidate_path), "--json"]
        if schema_path is not None:
            args.extend(["--schema", str(schema_path)])
        if suite_path is not None:
            args.extend(["--suite", str(suite_path)])
        payload = self._run_json(args)
        return TraceDiffReport.from_dict(payload)

    # ------------------------------------------------------------------
    # Simulator & CAPL transpiler (`fb-sim`)
    # ------------------------------------------------------------------

    def sim_run(
        self,
        schema_path: str | Path | None = None,
        *,
        duration_ms: int = 10_000,
        seed: int = 0xF1E1_DBEC,
        script_path: str | Path | None = None,
        scenario: str | None = None,
        output_trace: str | Path | None = None,
    ) -> SimSummary:
        """Run deterministic Restbus or EV-600 digital twin simulation."""
        args = [
            "sim",
            "run",
            "--duration-ms",
            str(duration_ms),
            "--seed",
            str(seed),
            "--json",
        ]
        if schema_path is not None:
            args.extend(["--schema", str(schema_path)])
        if script_path is not None:
            args.extend(["--script", str(script_path)])
        if scenario is not None:
            args.extend(["--scenario", scenario])
        if output_trace is not None:
            args.extend(["-o", str(output_trace)])
        payload = self._run_json(args)
        return SimSummary.from_dict(payload)

    def transpile_capl(
        self,
        capl_path: str | Path,
        *,
        output_path: str | Path | None = None,
    ) -> CaplTranspileReport:
        """Transpile a Vector CAPL (`.can`) script into sandboxed Fieldbench Script (`.fbs`)."""
        args = ["sim", "transpile-capl", str(capl_path), "--json"]
        if output_path is not None:
            args.extend(["-o", str(output_path)])
        payload = self._run_json(args)
        return CaplTranspileReport.from_dict(payload)

    # ------------------------------------------------------------------
    # Temporal assertions (`fb-assert`)
    # ------------------------------------------------------------------

    def assert_run(
        self,
        trace_path: str | Path,
        suite_path: str | Path,
        *,
        schema_path: str | Path | None = None,
        dt_ms: float | None = None,
        junit_out: str | Path | None = None,
        sarif_out: str | Path | None = None,
        html_out: str | Path | None = None,
    ) -> AssertionSuiteReport:
        """Evaluate an `.fbt` or JSON STL/MTL assertion suite against a trace."""
        args = ["assert", "run", str(trace_path), "--suite", str(suite_path), "--json"]
        if schema_path is not None:
            args.extend(["--schema", str(schema_path)])
        if dt_ms is not None:
            args.extend(["--dt-ms", f"{dt_ms:g}"])
        if junit_out is not None:
            args.extend(["--junit", str(junit_out)])
        if sarif_out is not None:
            args.extend(["--sarif", str(sarif_out)])
        if html_out is not None:
            args.extend(["--html", str(html_out)])
        payload = self._run_json(args)
        return AssertionSuiteReport.from_dict(payload)

    # ------------------------------------------------------------------
    # UDS Diagnostics (`fb-diag`)
    # ------------------------------------------------------------------

    def diag_flash(
        self,
        firmware_path: str | Path,
        *,
        ecu: str = "bms",
        base_addr: int = 0x0800_0000,
        security_level: int = 1,
        can_fd: bool = False,
        transport: str = "virtual",
    ) -> FlashReport:
        """Flash a firmware image via ISO 14229-1 UDS (`0x10`/`0x27`/`0x34`/`0x36`/`0x37`)."""
        args = [
            "diag",
            "flash",
            str(firmware_path),
            "--ecu",
            ecu,
            "--base-addr",
            f"0x{base_addr:X}",
            "--security-level",
            str(security_level),
            "--transport",
            transport,
            "--json",
        ]
        if can_fd:
            args.append("--can-fd")
        payload = self._run_json(args)
        return FlashReport.from_dict(payload)

    # ------------------------------------------------------------------
    # Offline licensing (`fb-license`)
    # ------------------------------------------------------------------

    def license_status(self, *, key: str | None = None) -> LicenseStatus:
        """Inspect active Ed25519 license tier and claims (or verify an explicit key)."""
        args = ["license", "status", "--json"]
        if key is not None:
            args = ["license", "verify", key, "--json"]
        payload = self._run_json(args)
        return LicenseStatus.from_dict(payload)
