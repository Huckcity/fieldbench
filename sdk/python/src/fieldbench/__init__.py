"""Fieldbench Python SDK — typed CLI wrapper, Team Hub client, and STL suite builder."""

from .client import FieldbenchCli, FieldbenchError
from .hub import FieldbenchHubClient
from .models import (
    AssertionDelta,
    AssertionOutcome,
    AssertionSuiteReport,
    AssertionVerdict,
    BusDatabaseSummary,
    BusLoadStats,
    CaplTranspileReport,
    CaplWarning,
    DiagExchange,
    FlashReport,
    LicenseClaims,
    LicenseStatus,
    LicenseTier,
    LintFinding,
    LintSeverity,
    SchedulabilityRow,
    SchemaDiffFinding,
    SignalDiffEntry,
    SimSummary,
    TimingDiffEntry,
    TraceDiffReport,
    TraceStats,
    ViolationInterval,
)
from .stl import StlAssertionSpec, StlBuilder

__version__ = "0.2.0"

__all__ = [
    "__version__",
    "AssertionDelta",
    "AssertionOutcome",
    "AssertionSuiteReport",
    "AssertionVerdict",
    "BusDatabaseSummary",
    "BusLoadStats",
    "CaplTranspileReport",
    "CaplWarning",
    "DiagExchange",
    "FieldbenchCli",
    "FieldbenchError",
    "FieldbenchHubClient",
    "FlashReport",
    "LicenseClaims",
    "LicenseStatus",
    "LicenseTier",
    "LintFinding",
    "LintSeverity",
    "SchedulabilityRow",
    "SchemaDiffFinding",
    "SignalDiffEntry",
    "SimSummary",
    "StlAssertionSpec",
    "StlBuilder",
    "TimingDiffEntry",
    "TraceDiffReport",
    "TraceStats",
    "ViolationInterval",
]
