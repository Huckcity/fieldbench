"""Fluent Python DSL builder for authoring Fieldbench `.fbt` STL/MTL assertion suites."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any, Literal

EdgeKind = Literal["rise", "fall", "level"]


def _escape_fbt_str(text: str) -> str:
    return (
        text.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )


def _format_ms(ms: int | float) -> str:
    if ms < 0:
        raise ValueError(f"duration must be non-negative, got {ms}")
    if float(ms).is_integer():
        return f"{int(ms)}ms"
    return f"{ms:g}ms"


def _format_interval(interval: tuple[str, str] | None) -> str:
    if interval is None:
        return ""
    start, end = interval
    if not start.strip() or not end.strip():
        raise ValueError("temporal interval bounds cannot be empty")
    return f"[{start.strip()}, {end.strip()}]"


def _format_can_id(can_id: int) -> str:
    if can_id < 0 or can_id > 0x1FFF_FFFF:
        raise ValueError(f"CAN ID out of 29-bit range: {can_id:#x}")
    return f"0x{can_id:X}"


@dataclass(frozen=True)
class StlAssertionSpec:
    """Single assertion entry inside a Fieldbench `.fbt` suite."""

    name: str
    formula: str
    description: str = ""
    unit: str | None = None
    severity: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "name": self.name,
            "formula": self.formula,
            "description": self.description,
        }
        if self.unit is not None:
            out["unit"] = self.unit
        if self.severity is not None:
            out["severity"] = self.severity
        return out


class StlBuilder:
    """Fluent builder for `.fbt` Signal Temporal Logic (STL/MTL) assertion suites.

    Example:
        >>> suite = (
        ...     StlBuilder("EV Safety")
        ...     .always("BMS.PackTemp <= 60.0", name="Thermal", unit="°C", severity="critical")
        ...     .latency("BrakePedal > 0.2", "BrakeLight == 1", within_ms=50)
        ...     .to_fbt()
        ... )
    """

    def __init__(self, name: str, description: str = "") -> None:
        if not name.strip():
            raise ValueError("suite name cannot be empty")
        self._name = name
        self._description = description
        self._assertions: list[StlAssertionSpec] = []

    @property
    def name(self) -> str:
        return self._name

    @property
    def description(self) -> str:
        return self._description

    @property
    def assertions(self) -> tuple[StlAssertionSpec, ...]:
        return tuple(self._assertions)

    def describe(self, description: str) -> StlBuilder:
        self._description = description
        return self

    def raw(
        self,
        formula: str,
        *,
        name: str,
        description: str = "",
        unit: str | None = None,
        severity: str | None = None,
    ) -> StlBuilder:
        if not name.strip():
            raise ValueError("assertion name cannot be empty")
        cleaned = formula.strip()
        if not cleaned:
            raise ValueError(f"assertion '{name}' formula cannot be empty")
        self._assertions.append(
            StlAssertionSpec(
                name=name,
                formula=cleaned,
                description=description,
                unit=unit,
                severity=severity,
            )
        )
        return self

    def always(
        self,
        expr: str,
        *,
        name: str,
        interval: tuple[str, str] | None = None,
        description: str = "",
        unit: str | None = None,
        severity: str | None = None,
    ) -> StlBuilder:
        iv = _format_interval(interval)
        return self.raw(
            f"always{iv} ({expr.strip()})",
            name=name,
            description=description,
            unit=unit,
            severity=severity,
        )

    def eventually(
        self,
        expr: str,
        *,
        name: str,
        interval: tuple[str, str] | None = None,
        description: str = "",
        unit: str | None = None,
        severity: str | None = None,
    ) -> StlBuilder:
        iv = _format_interval(interval)
        return self.raw(
            f"eventually{iv} ({expr.strip()})",
            name=name,
            description=description,
            unit=unit,
            severity=severity,
        )

    def historically(
        self,
        expr: str,
        *,
        name: str,
        interval: tuple[str, str] | None = None,
        description: str = "",
        unit: str | None = None,
        severity: str | None = None,
    ) -> StlBuilder:
        iv = _format_interval(interval)
        return self.raw(
            f"historically{iv} ({expr.strip()})",
            name=name,
            description=description,
            unit=unit,
            severity=severity,
        )

    def once(
        self,
        expr: str,
        *,
        name: str,
        interval: tuple[str, str] | None = None,
        description: str = "",
        unit: str | None = None,
        severity: str | None = None,
    ) -> StlBuilder:
        iv = _format_interval(interval)
        return self.raw(
            f"once{iv} ({expr.strip()})",
            name=name,
            description=description,
            unit=unit,
            severity=severity,
        )

    def until(
        self,
        lhs: str,
        rhs: str,
        *,
        name: str,
        interval: tuple[str, str] | None = None,
        description: str = "",
        unit: str | None = None,
        severity: str | None = None,
    ) -> StlBuilder:
        iv = _format_interval(interval)
        return self.raw(
            f"until{iv} ({lhs.strip()}, {rhs.strip()})",
            name=name,
            description=description,
            unit=unit,
            severity=severity,
        )

    def since(
        self,
        lhs: str,
        rhs: str,
        *,
        name: str,
        interval: tuple[str, str] | None = None,
        description: str = "",
        unit: str | None = None,
        severity: str | None = None,
    ) -> StlBuilder:
        iv = _format_interval(interval)
        return self.raw(
            f"since{iv} ({lhs.strip()}, {rhs.strip()})",
            name=name,
            description=description,
            unit=unit,
            severity=severity,
        )

    def latency(
        self,
        trigger: str,
        response: str,
        *,
        within_ms: int | float,
        name: str | None = None,
        edge: EdgeKind = "rise",
        min_ms: int | float = 0,
        description: str = "",
        unit: str | None = None,
        severity: str | None = None,
    ) -> StlBuilder:
        if within_ms < min_ms:
            raise ValueError(f"within_ms ({within_ms}) must be >= min_ms ({min_ms})")
        trig = trigger.strip()
        if edge == "rise":
            ant = f"rise({trig})"
        elif edge == "fall":
            ant = f"fall({trig})"
        elif edge == "level":
            ant = trig
        else:
            raise ValueError(f"unsupported edge kind: {edge!r}")
        lo = _format_ms(min_ms)
        hi = _format_ms(within_ms)
        label = name or f"Latency ({trig} -> {response.strip()} <= {hi})"
        formula = f"always ({ant} -> eventually[{lo}, {hi}] ({response.strip()}))"
        return self.raw(
            formula,
            name=label,
            description=description,
            unit=unit,
            severity=severity,
        )

    def bounds(
        self,
        signal: str,
        *,
        lo: float | None = None,
        hi: float | None = None,
        name: str,
        description: str = "",
        unit: str | None = None,
        severity: str | None = None,
    ) -> StlBuilder:
        if lo is None and hi is None:
            raise ValueError("bounds() requires at least one of lo or hi")
        if lo is not None and hi is not None and lo > hi:
            raise ValueError(f"bounds() lo ({lo}) cannot exceed hi ({hi})")
        sig = signal.strip()
        clauses: list[str] = []
        if lo is not None:
            clauses.append(f"{sig} >= {lo}")
        if hi is not None:
            clauses.append(f"{sig} <= {hi}")
        return self.always(
            " and ".join(clauses),
            name=name,
            description=description,
            unit=unit,
            severity=severity,
        )

    def rate_limit(
        self,
        signal: str,
        max_rate_per_s: float,
        *,
        name: str,
        absolute: bool = False,
        description: str = "",
        unit: str | None = None,
        severity: str | None = None,
    ) -> StlBuilder:
        expr = f"abs(deriv({signal.strip()}))" if absolute else f"deriv({signal.strip()})"
        return self.always(
            f"{expr} <= {max_rate_per_s}",
            name=name,
            description=description,
            unit=unit,
            severity=severity,
        )

    def bus_load_below(
        self,
        channel: int,
        max_pct: float,
        *,
        name: str,
        description: str = "",
        severity: str | None = None,
    ) -> StlBuilder:
        if channel < 0 or channel > 255:
            raise ValueError(f"CAN channel must be in 0..255, got {channel}")
        return self.always(
            f"bus_load({channel}) < {max_pct}",
            name=name,
            description=description,
            unit="%",
            severity=severity,
        )

    def cycle_jitter_below(
        self,
        can_id: int,
        max_ms: int | float,
        *,
        name: str,
        description: str = "",
        severity: str | None = None,
    ) -> StlBuilder:
        return self.always(
            f"cycle_jitter({_format_can_id(can_id)}) < {_format_ms(max_ms)}",
            name=name,
            description=description,
            unit="ms",
            severity=severity,
        )

    def cycle_period_within(
        self,
        can_id: int,
        max_ms: int | float,
        *,
        name: str,
        description: str = "",
        severity: str | None = None,
    ) -> StlBuilder:
        return self.always(
            f"cycle_period({_format_can_id(can_id)}) <= {_format_ms(max_ms)}",
            name=name,
            description=description,
            unit="ms",
            severity=severity,
        )

    def alive_counter(
        self,
        can_id: int,
        signal_name: str,
        *,
        name: str,
        description: str = "",
        severity: str | None = None,
    ) -> StlBuilder:
        if not signal_name.strip():
            raise ValueError("alive_counter signal_name cannot be empty")
        return self.always(
            f'alive_ok({_format_can_id(can_id)}, "{_escape_fbt_str(signal_name)}")',
            name=name,
            description=description,
            unit="cnt",
            severity=severity,
        )

    def frame_present(
        self,
        can_id: int,
        *,
        min_count: int | None = None,
        name: str,
        description: str = "",
        severity: str | None = None,
    ) -> StlBuilder:
        cid = _format_can_id(can_id)
        formula = f"frame_present({cid})"
        if min_count is not None:
            if min_count < 0:
                raise ValueError("min_count must be non-negative")
            formula = f"{formula} and frame_count({cid}) >= {min_count}"
        return self.raw(
            formula,
            name=name,
            description=description,
            unit="frames",
            severity=severity,
        )

    def to_fbt(self) -> str:
        """Render the suite into canonical `.fbt` syntax accepted by `fb-assert::parse_fbt_suite`."""
        lines: list[str] = [f'suite "{_escape_fbt_str(self._name)}"']
        if self._description:
            lines.append(f'description "{_escape_fbt_str(self._description)}"')

        for spec in self._assertions:
            lines.append("")
            header = f'assert "{_escape_fbt_str(spec.name)}"'
            attrs: list[str] = []
            if spec.unit is not None:
                attrs.append(f'unit="{_escape_fbt_str(spec.unit)}"')
            if spec.severity is not None:
                attrs.append(f'severity="{_escape_fbt_str(spec.severity)}"')
            if attrs:
                header += f" [{', '.join(attrs)}]"
            lines.append(f"{header}:")
            if spec.description:
                lines.append(f'  description "{_escape_fbt_str(spec.description)}"')
            lines.append(f"  {spec.formula}")

        return "\n".join(lines) + "\n"

    def to_dict(self) -> dict[str, Any]:
        """Serialize to the exact JSON object accepted by `fb-assert::parse_suite`."""
        return {
            "name": self._name,
            "description": self._description,
            "assertions": [spec.to_dict() for spec in self._assertions],
        }

    def to_json(self, *, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    def write(self, path: str | Path) -> Path:
        dest = Path(path)
        dest.write_text(self.to_fbt(), encoding="utf-8")
        return dest
