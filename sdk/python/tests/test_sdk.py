"""Unit test suite for the Fieldbench Python SDK."""

from __future__ import annotations

import base64
from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from urllib.error import HTTPError, URLError

SDK_SRC = Path(__file__).resolve().parent.parent / "src"
if str(SDK_SRC) not in sys.path:
    sys.path.insert(0, str(SDK_SRC))

from fieldbench import (  # noqa: E402
    AssertionSuiteReport,
    BusDatabaseSummary,
    CaplTranspileReport,
    FieldbenchCli,
    FieldbenchError,
    FieldbenchHubClient,
    FlashReport,
    LicenseStatus,
    LintFinding,
    SchedulabilityRow,
    SchemaDiffFinding,
    SimSummary,
    StlBuilder,
    TraceDiffReport,
    TraceStats,
    __version__,
)


class _FakeHttpResponse:
    def __init__(self, payload: object, status: int = 200) -> None:
        self._raw = json.dumps(payload).encode("utf-8")
        self.status = status

    def read(self) -> bytes:
        return self._raw

    def __enter__(self) -> _FakeHttpResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None


class TestStlBuilder(unittest.TestCase):
    def test_fluent_ev_safety_suite_fbt_rendering(self) -> None:
        fbt = (
            StlBuilder("EV Safety")
            .always("BMS.PackTemp <= 60.0", name="Thermal", unit="°C", severity="critical")
            .latency("BrakePedal > 0.2", "BrakeLight == 1", within_ms=50, name="Brake Light Latency")
            .to_fbt()
        )
        self.assertIn('suite "EV Safety"\n', fbt)
        self.assertIn('assert "Thermal" [unit="°C", severity="critical"]:\n', fbt)
        self.assertIn("  always (BMS.PackTemp <= 60.0)\n", fbt)
        self.assertIn('assert "Brake Light Latency":\n', fbt)
        self.assertIn(
            "  always (rise(BrakePedal > 0.2) -> eventually[0ms, 50ms] (BrakeLight == 1))\n",
            fbt,
        )

    def test_latency_default_name_and_edge_variants(self) -> None:
        builder = (
            StlBuilder("Edges")
            .latency("BrakePedal > 0.2", "BrakeLight == 1", within_ms=50)
            .latency("BrakePedal > 0.2", "BrakeLight == 0", within_ms=100, edge="fall", name="Release")
            .latency("Fault == 1", "Contactor == 0", within_ms=25.5, min_ms=5, edge="level", name="Cutoff")
        )
        specs = builder.assertions
        self.assertEqual(len(specs), 3)
        self.assertIn("50ms", specs[0].name)
        self.assertEqual(
            specs[1].formula,
            "always (fall(BrakePedal > 0.2) -> eventually[0ms, 100ms] (BrakeLight == 0))",
        )
        self.assertEqual(
            specs[2].formula,
            "always (Fault == 1 -> eventually[5ms, 25.5ms] (Contactor == 0))",
        )

    def test_bus_and_temporal_operators(self) -> None:
        builder = (
            StlBuilder("EV-600 Full", description="Full HIL suite")
            .bounds("BMS.PackVoltage", lo=300.0, hi=450.0, name="HV Window", unit="V")
            .rate_limit("BMS.PackTemp", 5.0, name="Thermal Runaway", unit="°C/s")
            .rate_limit("Inverter.Torque", 500.0, name="Torque Slew", absolute=True)
            .bus_load_below(0, 70, name="CAN0 Load")
            .cycle_jitter_below(0x100, 2, name="VCU Jitter")
            .cycle_period_within(0x200, 25, name="BMS Period")
            .alive_counter(0x100, "AliveCounter", name="VCU E2E")
            .frame_present(0x100, min_count=10, name="VCU Heartbeat")
            .until("Precharge == 1", "Contactor == 1", name="Precharge Handshake", interval=("0ms", "2s"))
            .since("DriveReady == 1", "KeyOn == 1", name="Key Interlock")
            .historically("Fault == 0", name="No Prior Fault", interval=("0ms", "500ms"))
            .once("CalDone == 1", name="Calibrated")
            .eventually("Ready == 1", name="Boot Ready", interval=("0ms", "1s"))
        )
        fbt = builder.to_fbt()
        self.assertIn("always (BMS.PackVoltage >= 300.0 and BMS.PackVoltage <= 450.0)", fbt)
        self.assertIn("always (deriv(BMS.PackTemp) <= 5.0)", fbt)
        self.assertIn("always (abs(deriv(Inverter.Torque)) <= 500.0)", fbt)
        self.assertIn("always (bus_load(0) < 70)", fbt)
        self.assertIn("always (cycle_jitter(0x100) < 2ms)", fbt)
        self.assertIn("always (cycle_period(0x200) <= 25ms)", fbt)
        self.assertIn('always (alive_ok(0x100, "AliveCounter"))', fbt)
        self.assertIn("frame_present(0x100) and frame_count(0x100) >= 10", fbt)
        self.assertIn("until[0ms, 2s] (Precharge == 1, Contactor == 1)", fbt)
        self.assertIn("since (DriveReady == 1, KeyOn == 1)", fbt)
        self.assertIn("historically[0ms, 500ms] (Fault == 0)", fbt)
        self.assertIn("once (CalDone == 1)", fbt)
        self.assertIn("eventually[0ms, 1s] (Ready == 1)", fbt)

    def test_escaping_json_and_file_write(self) -> None:
        builder = (
            StlBuilder('Suite "A\\B"')
            .describe("Line1\nLine2")
            .always("Sig <= 1", name='Check "X"', description="Uses\ttab")
        )
        fbt = builder.to_fbt()
        self.assertIn('suite "Suite \\"A\\\\B\\""', fbt)
        self.assertIn('description "Line1\\nLine2"', fbt)
        self.assertIn('assert "Check \\"X\\"":', fbt)
        self.assertIn('  description "Uses\\ttab"', fbt)

        parsed_json = json.loads(builder.to_json())
        self.assertEqual(parsed_json["name"], 'Suite "A\\B"')
        self.assertEqual(len(parsed_json["assertions"]), 1)

        with tempfile.TemporaryDirectory() as tmp:
            out = builder.write(Path(tmp) / "suite.fbt")
            self.assertEqual(out.read_text(encoding="utf-8"), fbt)

    def test_builder_validation_errors(self) -> None:
        with self.assertRaises(ValueError):
            StlBuilder("   ")
        with self.assertRaises(ValueError):
            StlBuilder("S").bounds("A", lo=None, hi=None, name="Bad")
        with self.assertRaises(ValueError):
            StlBuilder("S").bounds("A", lo=10, hi=5, name="Bad")
        with self.assertRaises(ValueError):
            StlBuilder("S").latency("A > 0", "B > 0", within_ms=5, min_ms=10)
        with self.assertRaises(ValueError):
            StlBuilder("S").cycle_jitter_below(0x2000_0000, 2, name="BadId")
        with self.assertRaises(ValueError):
            StlBuilder("S").bus_load_below(300, 70, name="BadCh")


class TestModels(unittest.TestCase):
    def test_bus_database_summary_from_full_database_and_summary_json(self) -> None:
        full_db = {
            "name": "EV600_Powertrain_Chassis",
            "version": "1.0.0",
            "protocol": "can_fd",
            "nominal_bitrate": 500000,
            "data_bitrate": 2000000,
            "nodes": {"VCU": {}, "BMS": {}},
            "messages": [
                {
                    "id": 0x100,
                    "name": "VCU_DriveCmd",
                    "dlc": 8,
                    "e2e": {"profile": "profile01", "data_id": 256},
                    "signals": [{"name": "TorqueCmd"}, {"name": "AliveCounter"}],
                },
                {
                    "id": 0x200,
                    "name": "BMS_PackStatus",
                    "dlc": 8,
                    "e2e": None,
                    "signals": [{"name": "PackTemp"}],
                },
            ],
        }
        summary = BusDatabaseSummary.from_dict(full_db)
        self.assertEqual(summary.name, "EV600_Powertrain_Chassis")
        self.assertEqual(summary.message_count, 2)
        self.assertEqual(summary.signal_count, 3)
        self.assertEqual(summary.e2e_protected_messages, 1)
        self.assertEqual(summary.nodes, ["BMS", "VCU"])
        self.assertEqual(BusDatabaseSummary.from_dict(summary.to_dict()), summary)

    def test_lint_and_schedulability_and_diff_deserialization(self) -> None:
        finding = LintFinding.from_dict(
            {
                "code": "FB001",
                "severity": "error",
                "message_id": 0x100,
                "message_name": "VCU_DriveCmd",
                "signal_name": None,
                "summary": "overlap between TorqueCmd and AliveCounter",
                "detail": "Bit layout collision at B0.b0",
            }
        )
        self.assertEqual(finding.code, "FB001")
        self.assertEqual(finding.severity, "error")

        row = SchedulabilityRow.from_dict(
            {
                "message_id": 0x100,
                "message_name": "VCU_DriveCmd",
                "period_ms": 10,
                "air_time_us": 270.0,
                "wcrt_us": 540.0,
                "schedulable": True,
                "utilization_pct": 2.7,
            }
        )
        self.assertTrue(row.schedulable)
        self.assertAlmostEqual(row.wcrt_us, 540.0)

        diff = SchemaDiffFinding.from_dict(
            {
                "breaking": True,
                "kind": "signal_start_bit_changed",
                "target": "VCU_DriveCmd.TorqueCmd",
                "before": "16",
                "after": "24",
            }
        )
        self.assertTrue(diff.breaking)

    def test_assertion_suite_report_with_violations(self) -> None:
        raw = {
            "suite_name": "EV-600 Safety",
            "generated_at": "2026-12-02T01:00:00Z",
            "trace_duration_ns": 60_000_000_000,
            "frame_count": 18420,
            "passed": 1,
            "failed": 1,
            "inconclusive": 0,
            "total_eval_us": 912,
            "verdicts": [
                {
                    "name": "Thermal",
                    "formula": "always (BMS.PackTemp <= 60.0)",
                    "description": "Pack temp ceiling",
                    "outcome": "pass",
                    "robustness": 8.42,
                    "worst_time_ns": 42_000_000_000,
                    "unit": "°C",
                    "violations": [],
                    "eval_time_us": 400,
                    "sample_count": 6001,
                },
                {
                    "name": "Brake Light",
                    "formula": "always (rise(BrakePedal > 0.2) -> eventually[0ms, 50ms] (BrakeLight == 1))",
                    "outcome": "fail",
                    "robustness": -0.5,
                    "worst_time_ns": 12_418_000_000,
                    "unit": "bool",
                    "violations": [
                        {
                            "start_ns": 12_400_000_000,
                            "end_ns": 12_430_000_000,
                            "min_robustness": -0.5,
                            "worst_time_ns": 12_418_000_000,
                            "blame": "BrakeLight remained 0 past 50ms deadline",
                        }
                    ],
                    "eval_time_us": 512,
                    "sample_count": 6001,
                },
            ],
        }
        report = AssertionSuiteReport.from_dict(raw)
        self.assertFalse(report.all_passed)
        self.assertAlmostEqual(report.duration_s, 60.0)
        self.assertTrue(report.verdicts[0].passed)
        self.assertFalse(report.verdicts[1].passed)
        self.assertAlmostEqual(report.verdicts[1].violations[0].duration_ms, 30.0)
        self.assertEqual(AssertionSuiteReport.from_dict(report.to_dict()), report)

    def test_trace_sim_capl_flash_and_license_models(self) -> None:
        stats = TraceStats.from_dict(
            {
                "source_format": "blf",
                "frame_count": 5000,
                "duration_ns": 10_000_000_000,
                "channels": [0, 1],
                "bus_load_pct": 31.4,
                "peak_window_load_pct": 44.2,
                "error_frames": 0,
                "id_counts": {"0x100": 1000, "0x200": 500},
            }
        )
        self.assertEqual(stats.unique_ids, 2)
        self.assertAlmostEqual(stats.duration_s, 10.0)

        diff = TraceDiffReport.from_dict(
            {
                "baseline_frames": 1000,
                "candidate_frames": 1002,
                "added_ids": [0x350],
                "removed_ids": [],
                "signal_diffs": [
                    {
                        "signal_path": "BMS.PackTemp",
                        "max_abs_diff": 1.2,
                        "rmse": 0.4,
                        "baseline_mean": 34.0,
                        "candidate_mean": 34.5,
                        "max_diff_time_ns": 5_000_000_000,
                    }
                ],
                "timing_diffs": [
                    {
                        "message_id": 0x100,
                        "message_name": "VCU_DriveCmd",
                        "baseline_avg_period_ms": 10.0,
                        "candidate_avg_period_ms": 10.1,
                        "baseline_max_jitter_ms": 0.2,
                        "candidate_max_jitter_ms": 0.4,
                    }
                ],
                "assertion_deltas": [
                    {
                        "name": "Thermal",
                        "baseline_robustness": 10.0,
                        "candidate_robustness": 8.0,
                        "delta": -2.0,
                        "regressed": True,
                    }
                ],
            }
        )
        self.assertTrue(diff.has_regressions)

        capl = CaplTranspileReport.from_dict(
            {
                "fbs_source": "on start { set_timer(\"t\", 10); }\n",
                "handlers_translated": 2,
                "variables_translated": 1,
                "functions_translated": 0,
                "timers_translated": 1,
                "messages_translated": 1,
                "total_constructs_translated": 5,
                "warnings": [
                    {
                        "line": 2,
                        "construct": '#pragma library("seedkey.dll")',
                        "message": "Win32 DLL unsupported",
                    }
                ],
            }
        )
        self.assertFalse(capl.is_clean)
        self.assertEqual(capl.warnings[0].line, 2)

        lic = LicenseStatus.from_dict(
            {
                "valid": True,
                "tier": "pro",
                "reason": "signature valid",
                "claims": {
                    "key_id": "fb_pro_01",
                    "tier": "pro",
                    "email": "hil@example.com",
                    "org": "EV Labs",
                    "seats": 1,
                    "issued_at": 1764633600,
                    "expires_at": None,
                },
            }
        )
        self.assertTrue(lic.valid)
        self.assertEqual(lic.claims.org, "EV Labs")  # type: ignore[union-attr]

        flash = FlashReport.from_dict(
            {
                "base_addr": 0x0800_0000,
                "bytes_transferred": 65536,
                "blocks_transferred": 16,
                "crc32": 0xDEADBEEF,
                "verified": True,
                "exchanges": [
                    {
                        "timestamp_ns": 1000,
                        "tx_id": 0x7E0,
                        "rx_id": 0x7E8,
                        "request": [0x10, 0x02],
                        "response": [0x50, 0x02, 0x00, 0x32, 0x01, 0xF4],
                        "service_name": "DiagnosticSessionControl",
                        "positive": True,
                        "summary": "Programming session active",
                    }
                ],
            }
        )
        self.assertTrue(flash.verified)
        self.assertEqual(flash.exchanges[0].tx_id, 0x7E0)


class TestFieldbenchCli(unittest.TestCase):
    def _make_cli(self, stdout_obj: object, returncode: int = 0, stderr: str = ""):
        recorded: list[tuple[list[str], dict[str, object]]] = []

        def fake_runner(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            recorded.append((cmd, kwargs))
            stdout = (
                stdout_obj
                if isinstance(stdout_obj, str)
                else json.dumps(stdout_obj)
            )
            return subprocess.CompletedProcess(cmd, returncode, stdout=stdout, stderr=stderr)

        return FieldbenchCli("/usr/local/bin/fieldbench", runner=fake_runner), recorded

    def test_schema_commands_build_exact_args(self) -> None:
        cli, rec = self._make_cli(
            [
                {
                    "code": "FB013",
                    "severity": "warning",
                    "summary": "High load",
                    "detail": "75%",
                }
            ]
        )
        findings = cli.schema_lint("ev600.dbc", strict=True)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].code, "FB013")
        self.assertEqual(
            rec[0][0],
            ["/usr/local/bin/fieldbench", "schema", "lint", "ev600.dbc", "--json", "--strict"],
        )

        cli2, rec2 = self._make_cli("")
        out = cli2.schema_convert("in.dbc", "out.arxml", to_format="arxml")
        self.assertEqual(out, Path("out.arxml"))
        self.assertEqual(
            rec2[0][0],
            [
                "/usr/local/bin/fieldbench",
                "schema",
                "convert",
                "in.dbc",
                "-o",
                "out.arxml",
                "--to",
                "arxml",
            ],
        )

        cli3, rec3 = self._make_cli(
            [
                {
                    "breaking": True,
                    "kind": "message_removed",
                    "target": "0x200",
                    "before": "BMS_PackStatus",
                    "after": "",
                }
            ]
        )
        diffs = cli3.schema_diff("v1.dbc", "v2.dbc", fail_on_breaking=True)
        self.assertEqual(len(diffs), 1)
        self.assertIn("--fail-on-breaking", rec3[0][0])

    def test_schema_schedulability_and_summary(self) -> None:
        cli, rec = self._make_cli(
            {
                "rows": [
                    {
                        "message_id": 0x100,
                        "message_name": "VCU",
                        "period_ms": 10,
                        "air_time_us": 270.0,
                        "wcrt_us": 270.0,
                        "schedulable": True,
                        "utilization_pct": 2.7,
                    }
                ]
            }
        )
        rows = cli.schema_schedulability("ev600.dbc")
        self.assertEqual(len(rows), 1)
        self.assertEqual(
            rec[0][0],
            ["/usr/local/bin/fieldbench", "schema", "schedulability", "ev600.dbc", "--json"],
        )

        cli2, rec2 = self._make_cli({"name": "EV600", "message_count": 12, "signal_count": 83})
        summary = cli2.schema_summary("ev600.dbc")
        self.assertEqual(summary.signal_count, 83)
        self.assertEqual(rec2[0][0][1:3], ["schema", "info"])

    def test_trace_commands(self) -> None:
        cli, rec = self._make_cli("")
        dest = cli.trace_convert("run.blf", "run.mf4", schema_path="ev600.dbc", to_format="mf4")
        self.assertEqual(dest, Path("run.mf4"))
        self.assertEqual(
            rec[0][0],
            [
                "/usr/local/bin/fieldbench",
                "trace",
                "convert",
                "run.blf",
                "-o",
                "run.mf4",
                "--schema",
                "ev600.dbc",
                "--to",
                "mf4",
            ],
        )

        cli2, rec2 = self._make_cli(
            {"source_format": "asc", "frame_count": 420, "duration_ns": 1_000_000_000}
        )
        st = cli2.trace_stats("run.asc", schema_path="ev600.dbc")
        self.assertEqual(st.frame_count, 420)
        self.assertEqual(rec2[0][0][1:4], ["trace", "stats", "run.asc"])

        cli3, rec3 = self._make_cli({"baseline_frames": 10, "candidate_frames": 12})
        td = cli3.trace_diff("a.blf", "b.blf", schema_path="ev600.dbc", suite_path="s.fbt")
        self.assertEqual(td.candidate_frames, 12)
        self.assertIn("--suite", rec3[0][0])

    def test_sim_capl_assert_diag_and_license_commands(self) -> None:
        cli_sim, rec_sim = self._make_cli({"duration_ms": 5000, "total_frames": 1250})
        sim = cli_sim.sim_run(
            "ev600.dbc",
            duration_ms=5000,
            seed=99,
            script_path="node.fbs",
            scenario="HardBrakingRegen",
            output_trace="out.blf",
        )
        self.assertIsInstance(sim, SimSummary)
        self.assertEqual(sim.total_frames, 1250)
        self.assertIn("--scenario", rec_sim[0][0])
        self.assertIn("HardBrakingRegen", rec_sim[0][0])

        cli_capl, rec_capl = self._make_cli(
            {
                "fbs_source": "on start {}\n",
                "handlers_translated": 1,
                "variables_translated": 0,
                "functions_translated": 0,
                "timers_translated": 0,
                "messages_translated": 0,
                "total_constructs_translated": 1,
                "warnings": [],
            }
        )
        capl = cli_capl.transpile_capl("ecu.can", output_path="ecu.fbs")
        self.assertTrue(capl.is_clean)
        self.assertEqual(rec_capl[0][0][-2:], ["-o", "ecu.fbs"])

        cli_assert, rec_assert = self._make_cli(
            {
                "suite_name": "EV",
                "generated_at": "2026-12-02T00:00:00Z",
                "trace_duration_ns": 1000,
                "frame_count": 10,
                "passed": 1,
                "failed": 0,
                "inconclusive": 0,
                "total_eval_us": 50,
                "verdicts": [],
            }
        )
        rep = cli_assert.assert_run(
            "run.blf",
            "safety.fbt",
            schema_path="ev600.dbc",
            dt_ms=5,
            junit_out="j.xml",
            sarif_out="s.sarif",
            html_out="r.html",
        )
        self.assertTrue(rep.all_passed)
        cmd = rec_assert[0][0]
        self.assertIn("--dt-ms", cmd)
        self.assertIn("--junit", cmd)
        self.assertIn("--sarif", cmd)
        self.assertIn("--html", cmd)

        cli_diag, rec_diag = self._make_cli(
            {
                "base_addr": 0x0800_0000,
                "bytes_transferred": 4096,
                "blocks_transferred": 2,
                "crc32": 1234,
                "verified": True,
                "exchanges": [],
            }
        )
        fl = cli_diag.diag_flash("fw.bin", ecu="inverter", can_fd=True)
        self.assertEqual(fl.bytes_transferred, 4096)
        self.assertIn("--can-fd", rec_diag[0][0])

        cli_lic, rec_lic = self._make_cli({"valid": False, "tier": "free", "reason": "none"})
        lic = cli_lic.license_status()
        self.assertEqual(lic.tier, "free")
        self.assertEqual(rec_lic[0][0][1:3], ["license", "status"])

        cli_lic2, rec_lic2 = self._make_cli({"valid": True, "tier": "team", "reason": "ok"})
        lic2 = cli_lic2.license_status(key="FB1.eyJ0aWVyIjoidGVhbSJ9.sig")
        self.assertTrue(lic2.valid)
        self.assertEqual(rec_lic2[0][0][1:3], ["license", "verify"])

    def test_cli_error_conditions(self) -> None:
        cli_fail, _ = self._make_cli("", returncode=2, stderr="parse error at line 4")
        with self.assertRaises(FieldbenchError) as ctx:
            cli_fail.schema_lint("bad.dbc")
        self.assertEqual(ctx.exception.returncode, 2)
        self.assertIn("parse error at line 4", str(ctx.exception))

        cli_bad_json, _ = self._make_cli("not-json{")
        with self.assertRaises(FieldbenchError):
            cli_bad_json.trace_stats("x.asc")

        cli_empty, _ = self._make_cli("   ")
        with self.assertRaises(FieldbenchError):
            cli_empty.license_status()

        def raise_missing(*args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
            raise FileNotFoundError("no such file")

        with self.assertRaises(FieldbenchError):
            FieldbenchCli("missing-fieldbench", runner=raise_missing).license_status()

        def raise_timeout(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            raise subprocess.TimeoutExpired(cmd, 1.0)

        with self.assertRaises(FieldbenchError):
            FieldbenchCli("fieldbench", timeout_s=1.0, runner=raise_timeout).license_status()


class TestFieldbenchHubClient(unittest.TestCase):
    def test_hub_workflow_serialization_and_auth(self) -> None:
        calls: list[tuple[str, str, dict[str, str], dict[str, object] | None]] = []
        responses = iter(
            [
                {"status": "ok", "version": "0.2.0"},
                {"token": "tok_live_session_123", "email": "hil@example.com"},
                {"id": "proj_1", "name": "EV-600"},
                {"id": "sch_1", "filename": "ev600.dbc"},
                {"id": "tr_1", "filename": "run.blf"},
                {
                    "report": {
                        "suite_name": "EV",
                        "generated_at": "2026-12-02T01:00:00Z",
                        "trace_duration_ns": 5_000_000_000,
                        "frame_count": 500,
                        "passed": 2,
                        "failed": 0,
                        "inconclusive": 0,
                        "total_eval_us": 120,
                        "verdicts": [],
                    }
                },
                {"share_token": "sh_abc", "kind": "assertion_report"},
            ]
        )

        def fake_opener(req, timeout=30.0):  # noqa: ANN001, ANN202
            body = json.loads(req.data.decode("utf-8")) if req.data else None
            headers = {k.lower(): v for k, v in req.header_items()}
            calls.append((req.get_method(), req.full_url, headers, body))
            return _FakeHttpResponse(next(responses))

        hub = FieldbenchHubClient("http://127.0.0.1:8080/", opener=fake_opener)
        self.assertEqual(hub.health()["status"], "ok")
        self.assertNotIn("authorization", calls[0][2])

        hub.login("hil@example.com", "pw")
        self.assertEqual(hub.token, "tok_live_session_123")

        proj = hub.create_project("EV-600", description="HIL bench")
        self.assertEqual(proj["id"], "proj_1")
        self.assertEqual(calls[2][2]["authorization"], "Bearer tok_live_session_123")

        hub.upload_schema("proj_1", "ev600.dbc", b'VERSION ""\n')
        self.assertEqual(calls[3][3]["content"], 'VERSION ""\n')  # type: ignore[index]

        raw_blf = b"LOGG\x00\x01\x02\x03"
        hub.upload_trace("proj_1", "run.blf", raw_blf, schema_id="sch_1")
        self.assertEqual(
            calls[4][3]["content_base64"],  # type: ignore[index]
            base64.b64encode(raw_blf).decode("ascii"),
        )
        self.assertEqual(calls[4][3]["schema_id"], "sch_1")  # type: ignore[index]

        fbt = StlBuilder("EV").always("BMS.PackTemp <= 60", name="T").to_fbt()
        report = hub.run_assert("proj_1", "tr_1", fbt, schema_id="sch_1", dt_ms=10.0)
        self.assertTrue(report.all_passed)
        self.assertEqual(report.passed, 2)
        self.assertEqual(calls[5][1], "http://127.0.0.1:8080/api/v1/projects/proj_1/assert")

        share = hub.get_share("sh_abc")
        self.assertEqual(share["kind"], "assertion_report")
        self.assertEqual(calls[6][1], "http://127.0.0.1:8080/api/v1/shares/sh_abc")

    def test_hub_http_and_network_errors(self) -> None:
        def raise_http(req, timeout=30.0):  # noqa: ANN001, ANN202
            raise HTTPError(
                req.full_url,
                403,
                "Forbidden",
                hdrs={},  # type: ignore[arg-type]
                fp=BytesIO(b'{"error":"tenant isolation denied"}'),
            )

        hub = FieldbenchHubClient("http://127.0.0.1:8080", opener=raise_http)
        with self.assertRaises(FieldbenchError) as ctx:
            hub.get_share("forbidden")
        self.assertEqual(ctx.exception.status_code, 403)
        self.assertIn("tenant isolation denied", str(ctx.exception))

        def raise_net(req, timeout=30.0):  # noqa: ANN001, ANN202
            raise URLError("connection refused")

        hub2 = FieldbenchHubClient("http://127.0.0.1:9999", opener=raise_net)
        with self.assertRaises(FieldbenchError) as ctx2:
            hub2.health()
        self.assertIn("connection refused", str(ctx2.exception))

    def test_package_version(self) -> None:
        self.assertEqual(__version__, "0.2.0")

    def test_hub_url_encodes_project_and_share_ids(self) -> None:
        seen_urls: list[str] = []

        def fake_opener(req, timeout=30.0):  # noqa: ANN001, ANN202
            seen_urls.append(req.full_url)
            return _FakeHttpResponse({"ok": True})

        hub = FieldbenchHubClient("https://hub.fieldbench.dev", token="abc", opener=fake_opener)
        hub.upload_schema("team/ev 600", "bus.dbc", "VERSION \"\"\n")
        hub.get_share("tok/with space")
        self.assertEqual(
            seen_urls[0],
            "https://hub.fieldbench.dev/api/v1/projects/team%2Fev%20600/schemas",
        )
        self.assertEqual(
            seen_urls[1],
            "https://hub.fieldbench.dev/api/v1/shares/tok%2Fwith%20space",
        )

    def test_hub_empty_body_and_invalid_json(self) -> None:
        class _RawResp:
            def __init__(self, raw: bytes) -> None:
                self._raw = raw

            def read(self) -> bytes:
                return self._raw

            def __enter__(self) -> _RawResp:
                return self

            def __exit__(self, *args: object) -> None:
                return None

        hub_empty = FieldbenchHubClient(opener=lambda req, timeout=30.0: _RawResp(b""))
        self.assertEqual(hub_empty.health(), {})

        hub_bad = FieldbenchHubClient(opener=lambda req, timeout=30.0: _RawResp(b"<html>502</html>"))
        with self.assertRaises(FieldbenchError):
            hub_bad.health()

    def test_cli_merges_custom_env(self) -> None:
        seen_env: list[dict[str, str] | None] = []

        def fake_runner(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            seen_env.append(kwargs.get("env"))  # type: ignore[arg-type]
            return subprocess.CompletedProcess(
                cmd, 0, stdout='{"valid":false,"tier":"free","reason":"none"}', stderr=""
            )

        cli = FieldbenchCli(env={"FIELDBENCH_LICENSE": "FB1.test.sig"}, runner=fake_runner)
        cli.license_status()
        self.assertIsNotNone(seen_env[0])
        self.assertEqual(seen_env[0]["FIELDBENCH_LICENSE"], "FB1.test.sig")  # type: ignore[index]

    def test_stl_builder_bounded_always_and_raw(self) -> None:
        fbt = (
            StlBuilder("Windowed")
            .always("PackVoltage >= 350", name="Startup Hold", interval=("100ms", "500ms"))
            .raw("frame_present(0x200) and not (Fault == 1)", name="Custom")
            .to_fbt()
        )
        self.assertIn("always[100ms, 500ms] (PackVoltage >= 350)", fbt)
        self.assertIn("frame_present(0x200) and not (Fault == 1)", fbt)

    def test_model_rejects_non_mapping_input(self) -> None:
        with self.assertRaises(ValueError):
            BusDatabaseSummary.from_dict(["not", "a", "dict"])  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            LintFinding.from_dict("bad")  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
