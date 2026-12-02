"""Typed dataclasses mirroring Fieldbench `fb-core`, `fb-sim`, `fb-diag`, and `fb-license` JSON schemas."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal, Mapping

LintSeverity = Literal["error", "warning", "info"]
AssertionOutcome = Literal["pass", "fail", "inconclusive"]
LicenseTier = Literal["free", "pro", "team", "site"]


def _as_dict(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"Expected JSON object, got {type(value).__name__}")
    return dict(value)


@dataclass(frozen=True)
class BusDatabaseSummary:
    """High-level summary of a parsed CAN/CAN-FD/LIN/J1939 bus database."""

    name: str
    version: str = ""
    protocol: str = "can20"
    nominal_bitrate: int = 500_000
    data_bitrate: int | None = None
    node_count: int = 0
    message_count: int = 0
    signal_count: int = 0
    e2e_protected_messages: int = 0
    nodes: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> BusDatabaseSummary:
        d = _as_dict(data)
        # Support both pre-summarized payloads and full serialized `BusDatabase` objects.
        if "messages" in d and isinstance(d["messages"], list) and "message_count" not in d:
            messages = d["messages"]
            nodes_raw = d.get("nodes", {})
            node_names = (
                sorted(nodes_raw.keys())
                if isinstance(nodes_raw, Mapping)
                else [str(n) for n in nodes_raw]
            )
            sig_count = sum(len(m.get("signals", [])) for m in messages if isinstance(m, Mapping))
            e2e_count = sum(
                1 for m in messages if isinstance(m, Mapping) and m.get("e2e") is not None
            )
            return cls(
                name=str(d.get("name", "unnamed")),
                version=str(d.get("version", "")),
                protocol=str(d.get("protocol", "can20")),
                nominal_bitrate=int(d.get("nominal_bitrate", 500_000)),
                data_bitrate=int(d["data_bitrate"]) if d.get("data_bitrate") is not None else None,
                node_count=len(node_names),
                message_count=len(messages),
                signal_count=sig_count,
                e2e_protected_messages=e2e_count,
                nodes=node_names,
            )

        return cls(
            name=str(d["name"]),
            version=str(d.get("version", "")),
            protocol=str(d.get("protocol", "can20")),
            nominal_bitrate=int(d.get("nominal_bitrate", 500_000)),
            data_bitrate=int(d["data_bitrate"]) if d.get("data_bitrate") is not None else None,
            node_count=int(d.get("node_count", len(d.get("nodes", [])))),
            message_count=int(d.get("message_count", 0)),
            signal_count=int(d.get("signal_count", 0)),
            e2e_protected_messages=int(d.get("e2e_protected_messages", 0)),
            nodes=[str(n) for n in d.get("nodes", [])],
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class LintFinding:
    """Static database lint diagnostic (`FB001`–`FB015`) from `fb-schema`."""

    code: str
    severity: LintSeverity
    summary: str
    detail: str
    message_id: int | None = None
    message_name: str | None = None
    signal_name: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> LintFinding:
        d = _as_dict(data)
        return cls(
            code=str(d["code"]),
            severity=d["severity"],
            summary=str(d["summary"]),
            detail=str(d["detail"]),
            message_id=int(d["message_id"]) if d.get("message_id") is not None else None,
            message_name=str(d["message_name"]) if d.get("message_name") is not None else None,
            signal_name=str(d["signal_name"]) if d.get("signal_name") is not None else None,
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SchedulabilityRow:
    """Tindell-Davis fixed-priority WCRT schedulability row for one cyclic CAN frame."""

    message_id: int
    message_name: str
    period_ms: int
    air_time_us: float
    wcrt_us: float
    schedulable: bool
    utilization_pct: float

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SchedulabilityRow:
        d = _as_dict(data)
        return cls(
            message_id=int(d["message_id"]),
            message_name=str(d["message_name"]),
            period_ms=int(d["period_ms"]),
            air_time_us=float(d["air_time_us"]),
            wcrt_us=float(d["wcrt_us"]),
            schedulable=bool(d["schedulable"]),
            utilization_pct=float(d["utilization_pct"]),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SchemaDiffFinding:
    """Schema breaking/non-breaking diff entry between two bus databases."""

    breaking: bool
    kind: str
    target: str
    before: str
    after: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SchemaDiffFinding:
        d = _as_dict(data)
        return cls(
            breaking=bool(d["breaking"]),
            kind=str(d["kind"]),
            target=str(d["target"]),
            before=str(d["before"]),
            after=str(d["after"]),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ViolationInterval:
    """Contiguous time interval where quantitative STL robustness fell below zero."""

    start_ns: int
    end_ns: int
    min_robustness: float
    worst_time_ns: int
    blame: str

    @property
    def duration_ms(self) -> float:
        return max(0, self.end_ns - self.start_ns) / 1_000_000.0

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ViolationInterval:
        d = _as_dict(data)
        return cls(
            start_ns=int(d["start_ns"]),
            end_ns=int(d["end_ns"]),
            min_robustness=float(d["min_robustness"]),
            worst_time_ns=int(d["worst_time_ns"]),
            blame=str(d["blame"]),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class AssertionVerdict:
    """Quantitative STL/MTL verdict for a single assertion in a suite."""

    name: str
    formula: str
    outcome: AssertionOutcome
    robustness: float
    eval_time_us: int
    sample_count: int
    description: str = ""
    worst_time_ns: int | None = None
    unit: str | None = None
    violations: list[ViolationInterval] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return self.outcome == "pass"

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AssertionVerdict:
        d = _as_dict(data)
        return cls(
            name=str(d["name"]),
            formula=str(d["formula"]),
            outcome=d["outcome"],
            robustness=float(d["robustness"]),
            eval_time_us=int(d["eval_time_us"]),
            sample_count=int(d["sample_count"]),
            description=str(d.get("description", "")),
            worst_time_ns=(
                int(d["worst_time_ns"]) if d.get("worst_time_ns") is not None else None
            ),
            unit=str(d["unit"]) if d.get("unit") is not None else None,
            violations=[ViolationInterval.from_dict(v) for v in d.get("violations", [])],
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class AssertionSuiteReport:
    """Full compliance report produced by `fb-assert` / `fieldbench assert run`."""

    suite_name: str
    generated_at: str
    trace_duration_ns: int
    frame_count: int
    passed: int
    failed: int
    inconclusive: int
    total_eval_us: int
    verdicts: list[AssertionVerdict] = field(default_factory=list)

    @property
    def all_passed(self) -> bool:
        return self.failed == 0 and self.inconclusive == 0 and self.passed > 0

    @property
    def duration_s(self) -> float:
        return self.trace_duration_ns / 1_000_000_000.0

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AssertionSuiteReport:
        d = _as_dict(data)
        return cls(
            suite_name=str(d["suite_name"]),
            generated_at=str(d.get("generated_at", "")),
            trace_duration_ns=int(d.get("trace_duration_ns", 0)),
            frame_count=int(d.get("frame_count", 0)),
            passed=int(d.get("passed", 0)),
            failed=int(d.get("failed", 0)),
            inconclusive=int(d.get("inconclusive", 0)),
            total_eval_us=int(d.get("total_eval_us", 0)),
            verdicts=[AssertionVerdict.from_dict(v) for v in d.get("verdicts", [])],
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class TraceStats:
    """Summary statistics for a captured or converted bus trace log."""

    source_format: str
    frame_count: int
    duration_ns: int
    channels: list[int] = field(default_factory=list)
    unique_ids: int = 0
    bus_load_pct: float = 0.0
    peak_window_load_pct: float = 0.0
    error_frames: int = 0
    id_counts: dict[str, int] = field(default_factory=dict)

    @property
    def duration_s(self) -> float:
        return self.duration_ns / 1_000_000_000.0

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TraceStats:
        d = _as_dict(data)
        raw_counts = d.get("id_counts", {})
        counts = {str(k): int(v) for k, v in raw_counts.items()} if isinstance(raw_counts, Mapping) else {}
        return cls(
            source_format=str(d.get("source_format", "unknown")),
            frame_count=int(d.get("frame_count", 0)),
            duration_ns=int(d.get("duration_ns", 0)),
            channels=[int(c) for c in d.get("channels", [])],
            unique_ids=int(d.get("unique_ids", len(counts))),
            bus_load_pct=float(d.get("bus_load_pct", 0.0)),
            peak_window_load_pct=float(d.get("peak_window_load_pct", 0.0)),
            error_frames=int(d.get("error_frames", 0)),
            id_counts=counts,
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SignalDiffEntry:
    signal_path: str
    max_abs_diff: float
    rmse: float
    baseline_mean: float
    candidate_mean: float
    max_diff_time_ns: int

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SignalDiffEntry:
        d = _as_dict(data)
        return cls(
            signal_path=str(d["signal_path"]),
            max_abs_diff=float(d["max_abs_diff"]),
            rmse=float(d["rmse"]),
            baseline_mean=float(d["baseline_mean"]),
            candidate_mean=float(d["candidate_mean"]),
            max_diff_time_ns=int(d["max_diff_time_ns"]),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class TimingDiffEntry:
    message_id: int
    message_name: str
    baseline_avg_period_ms: float
    candidate_avg_period_ms: float
    baseline_max_jitter_ms: float
    candidate_max_jitter_ms: float

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TimingDiffEntry:
        d = _as_dict(data)
        return cls(
            message_id=int(d["message_id"]),
            message_name=str(d["message_name"]),
            baseline_avg_period_ms=float(d["baseline_avg_period_ms"]),
            candidate_avg_period_ms=float(d["candidate_avg_period_ms"]),
            baseline_max_jitter_ms=float(d["baseline_max_jitter_ms"]),
            candidate_max_jitter_ms=float(d["candidate_max_jitter_ms"]),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class AssertionDelta:
    name: str
    baseline_robustness: float
    candidate_robustness: float
    delta: float
    regressed: bool

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AssertionDelta:
        d = _as_dict(data)
        return cls(
            name=str(d["name"]),
            baseline_robustness=float(d["baseline_robustness"]),
            candidate_robustness=float(d["candidate_robustness"]),
            delta=float(d["delta"]),
            regressed=bool(d["regressed"]),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class TraceDiffReport:
    """Regression comparison between baseline and candidate bus captures."""

    baseline_frames: int
    candidate_frames: int
    added_ids: list[int] = field(default_factory=list)
    removed_ids: list[int] = field(default_factory=list)
    signal_diffs: list[SignalDiffEntry] = field(default_factory=list)
    timing_diffs: list[TimingDiffEntry] = field(default_factory=list)
    assertion_deltas: list[AssertionDelta] = field(default_factory=list)

    @property
    def has_regressions(self) -> bool:
        return any(a.regressed for a in self.assertion_deltas)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> TraceDiffReport:
        d = _as_dict(data)
        return cls(
            baseline_frames=int(d["baseline_frames"]),
            candidate_frames=int(d["candidate_frames"]),
            added_ids=[int(x) for x in d.get("added_ids", [])],
            removed_ids=[int(x) for x in d.get("removed_ids", [])],
            signal_diffs=[SignalDiffEntry.from_dict(x) for x in d.get("signal_diffs", [])],
            timing_diffs=[TimingDiffEntry.from_dict(x) for x in d.get("timing_diffs", [])],
            assertion_deltas=[AssertionDelta.from_dict(x) for x in d.get("assertion_deltas", [])],
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class BusLoadStats:
    channel: int
    frame_count: int
    total_bits: int
    duration_ns: int
    bus_load_pct: float
    peak_window_load_pct: float
    arbitration_delays: int
    max_arb_delay_us: float
    error_frames: int

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> BusLoadStats:
        d = _as_dict(data)
        return cls(
            channel=int(d["channel"]),
            frame_count=int(d["frame_count"]),
            total_bits=int(d["total_bits"]),
            duration_ns=int(d["duration_ns"]),
            bus_load_pct=float(d["bus_load_pct"]),
            peak_window_load_pct=float(d["peak_window_load_pct"]),
            arbitration_delays=int(d["arbitration_delays"]),
            max_arb_delay_us=float(d["max_arb_delay_us"]),
            error_frames=int(d["error_frames"]),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SimSummary:
    """Summary returned by `fb-sim` / `fieldbench sim run`."""

    duration_ms: int
    total_frames: int
    bus_stats: list[BusLoadStats] = field(default_factory=list)
    ecu_tx_counts: dict[str, int] = field(default_factory=dict)
    faults_triggered: int = 0
    script_assertions_passed: int = 0
    script_assertions_failed: int = 0
    script_logs: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SimSummary:
        d = _as_dict(data)
        tx = d.get("ecu_tx_counts", {})
        return cls(
            duration_ms=int(d["duration_ms"]),
            total_frames=int(d["total_frames"]),
            bus_stats=[BusLoadStats.from_dict(b) for b in d.get("bus_stats", [])],
            ecu_tx_counts={str(k): int(v) for k, v in tx.items()} if isinstance(tx, Mapping) else {},
            faults_triggered=int(d.get("faults_triggered", 0)),
            script_assertions_passed=int(d.get("script_assertions_passed", 0)),
            script_assertions_failed=int(d.get("script_assertions_failed", 0)),
            script_logs=[str(line) for line in d.get("script_logs", [])],
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class CaplWarning:
    """Structured warning for an unsupported or Vector-proprietary CAPL construct."""

    line: int
    construct: str
    message: str

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CaplWarning:
        d = _as_dict(data)
        return cls(
            line=int(d["line"]),
            construct=str(d["construct"]),
            message=str(d["message"]),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class CaplTranspileReport:
    """Report emitted by `fb-sim::transpile_capl` / `fieldbench sim transpile-capl`."""

    fbs_source: str
    handlers_translated: int
    variables_translated: int
    functions_translated: int
    timers_translated: int
    messages_translated: int
    total_constructs_translated: int
    warnings: list[CaplWarning] = field(default_factory=list)

    @property
    def is_clean(self) -> bool:
        return len(self.warnings) == 0

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CaplTranspileReport:
        d = _as_dict(data)
        return cls(
            fbs_source=str(d["fbs_source"]),
            handlers_translated=int(d["handlers_translated"]),
            variables_translated=int(d["variables_translated"]),
            functions_translated=int(d["functions_translated"]),
            timers_translated=int(d["timers_translated"]),
            messages_translated=int(d["messages_translated"]),
            total_constructs_translated=int(d["total_constructs_translated"]),
            warnings=[CaplWarning.from_dict(w) for w in d.get("warnings", [])],
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class DiagExchange:
    """Single UDS ISO 14229-1 request/response exchange."""

    timestamp_ns: int
    tx_id: int
    rx_id: int
    request: list[int]
    response: list[int]
    service_name: str
    positive: bool
    summary: str
    nrc: str | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DiagExchange:
        d = _as_dict(data)
        return cls(
            timestamp_ns=int(d["timestamp_ns"]),
            tx_id=int(d["tx_id"]),
            rx_id=int(d["rx_id"]),
            request=[int(b) for b in d.get("request", [])],
            response=[int(b) for b in d.get("response", [])],
            service_name=str(d["service_name"]),
            positive=bool(d["positive"]),
            summary=str(d.get("summary", "")),
            nrc=str(d["nrc"]) if d.get("nrc") is not None else None,
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class FlashReport:
    """Outcome of a UDS ISO 14229-1 firmware flash (`0x34`/`0x36`/`0x37` + CRC-32 check)."""

    base_addr: int
    bytes_transferred: int
    blocks_transferred: int
    crc32: int
    verified: bool
    exchanges: list[DiagExchange] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> FlashReport:
        d = _as_dict(data)
        return cls(
            base_addr=int(d["base_addr"]),
            bytes_transferred=int(d["bytes_transferred"]),
            blocks_transferred=int(d["blocks_transferred"]),
            crc32=int(d["crc32"]),
            verified=bool(d["verified"]),
            exchanges=[DiagExchange.from_dict(e) for e in d.get("exchanges", [])],
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class LicenseClaims:
    """Verified claims decoded from an offline Ed25519 Fieldbench license key."""

    key_id: str
    tier: LicenseTier
    email: str
    seats: int
    issued_at: int
    org: str | None = None
    expires_at: int | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> LicenseClaims:
        d = _as_dict(data)
        return cls(
            key_id=str(d["key_id"]),
            tier=d["tier"],
            email=str(d["email"]),
            seats=int(d["seats"]),
            issued_at=int(d["issued_at"]),
            org=str(d["org"]) if d.get("org") is not None else None,
            expires_at=int(d["expires_at"]) if d.get("expires_at") is not None else None,
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class LicenseStatus:
    """Result of offline Ed25519 license verification."""

    valid: bool
    tier: LicenseTier
    reason: str
    claims: LicenseClaims | None = None

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> LicenseStatus:
        d = _as_dict(data)
        claims_raw = d.get("claims")
        return cls(
            valid=bool(d["valid"]),
            tier=d["tier"],
            reason=str(d.get("reason", "")),
            claims=LicenseClaims.from_dict(claims_raw) if claims_raw is not None else None,
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
