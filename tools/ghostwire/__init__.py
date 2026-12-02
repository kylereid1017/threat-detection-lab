"""GhostWire: Runtime MCP Provenance Proxy, Dual-Hazard Taint Engine & Behavioral Attributor."""

from __future__ import annotations

from tools.ghostwire.cadence import AuditCadenceAnalyzer, BehavioralFinding
from tools.ghostwire.proxy import StdioJsonRpcProxy, patch_agent_config
from tools.ghostwire.secrets_guard import SecretLeakError, assert_no_raw_secrets, hash_value
from tools.ghostwire.taint import (
    PolicyDecision,
    PolicyMode,
    PostCallObservation,
    SessionProvenanceEngine,
    VerdictAction,
)
from tools.ghostwire.taxonomy import (
    RuntimeCapability,
    ToolClassification,
    classify_tool_schema,
)
from tools.ghostwire.telemetry import AuditTelemetryEmitter

__version__ = "0.1.0"

__all__ = [
    "AuditCadenceAnalyzer",
    "AuditTelemetryEmitter",
    "BehavioralFinding",
    "PolicyDecision",
    "PolicyMode",
    "PostCallObservation",
    "RuntimeCapability",
    "SecretLeakError",
    "SessionProvenanceEngine",
    "StdioJsonRpcProxy",
    "ToolClassification",
    "VerdictAction",
    "__version__",
    "assert_no_raw_secrets",
    "classify_tool_schema",
    "hash_value",
    "patch_agent_config",
]
