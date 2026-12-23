"""Deterministic SHA-384 Merkle receipts and output formatters for esim-sgp22-lint."""

from __future__ import annotations

import hashlib
import json
from typing import Any, Mapping, Sequence

CONTRACT: str = "esim-sgp22-lint/v0.1"
PACKAGE_VERSION: str = "0.1.0"

CONSTITUTIONAL_ADVISORY: dict[str, Any] = {
    "axiom": "measurement != evidence != belief update != action",
    "advisory_only": True,
    "read_only": True,
    "network_access": False,
    "shell_execution": False,
    "bypass_or_exploit_capable": False,
    "external_actions": 0,
}

SEVERITY_ORDER: dict[str, int] = {
    "ERROR": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}

_ANSI_RESET = "\033[0m"
_ANSI_BOLD = "\033[1m"
_ANSI_DIM = "\033[2m"
_ANSI_COLORS: dict[str, str] = {
    "ERROR": "\033[91m",
    "HIGH": "\033[31m",
    "MEDIUM": "\033[33m",
    "LOW": "\033[36m",
    "INFO": "\033[32m",
}


def canonical_json(payload: Any) -> str:
    """Serialize payload into deterministic canonical JSON (sorted keys, compact separators)."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_hex(data: bytes) -> str:
    """Return lowercase SHA-256 hex digest."""
    return hashlib.sha256(data).hexdigest()


def sha384_hex(data: bytes) -> str:
    """Return lowercase SHA-384 hex digest."""
    return hashlib.sha384(data).hexdigest()


def merkle_root_sha384(leaves: Sequence[str | bytes]) -> str:
    """Compute a domain-separated deterministic binary SHA-384 Merkle root.

    Uses 0x00 prefix for leaf nodes and 0x01 prefix for internal nodes to prevent
    second-preimage confusion between leaf and branch digests.
    """
    if not leaves:
        return hashlib.sha384(b"\x00esim-sgp22-lint:empty").digest().hex()

    level: list[bytes] = []
    for leaf in leaves:
        raw = leaf if isinstance(leaf, bytes) else leaf.encode("utf-8")
        level.append(hashlib.sha384(b"\x00" + raw).digest())

    while len(level) > 1:
        next_level: list[bytes] = []
        for idx in range(0, len(level), 2):
            left = level[idx]
            right = level[idx + 1] if (idx + 1) < len(level) else left
            next_level.append(hashlib.sha384(b"\x01" + left + right).digest())
        level = next_level

    return level[0].hex()


def count_severities(findings: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    """Count findings per severity level in canonical severity order."""
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for item in findings:
        sev = str(item.get("severity", "INFO")).upper()
        counts[sev] = counts.get(sev, 0) + 1
    return counts


def build_report(
    *,
    kind: str,
    source: str,
    input_sha256: str,
    redacted: bool,
    summary: Mapping[str, Any],
    data: Mapping[str, Any],
    findings: Sequence[Mapping[str, Any]],
    merkle_leaves: Sequence[str | bytes] | None = None,
) -> dict[str, Any]:
    """Assemble a deterministic audit report sealed with a SHA-384 Merkle receipt."""
    normalized_findings = [dict(f) for f in findings]
    severity_counts = count_severities(normalized_findings)
    enriched_summary = dict(summary)
    enriched_summary["finding_count"] = len(normalized_findings)
    enriched_summary["severity_counts"] = severity_counts
    enriched_summary["has_errors"] = (
        severity_counts.get("ERROR", 0) > 0 or severity_counts.get("HIGH", 0) > 0
    )

    if merkle_leaves is None:
        leaves: list[str] = [
            f"input:{input_sha256}",
            f"summary:{canonical_json(enriched_summary)}",
            *(canonical_json(f) for f in normalized_findings),
        ]
    else:
        leaves = [
            leaf.decode("utf-8", errors="replace") if isinstance(leaf, bytes) else str(leaf)
            for leaf in merkle_leaves
        ]

    merkle_root = merkle_root_sha384(leaves)
    receipt_body = {
        "contract": CONTRACT,
        "version": PACKAGE_VERSION,
        "kind": kind,
        "input_sha256": input_sha256,
        "redacted": bool(redacted),
        "merkle_root_sha384": merkle_root,
        "summary": enriched_summary,
        "findings": normalized_findings,
    }
    receipt_sha384 = sha384_hex(canonical_json(receipt_body).encode("utf-8"))

    return {
        "contract": CONTRACT,
        "version": PACKAGE_VERSION,
        "kind": kind,
        "source": source,
        "redacted": bool(redacted),
        "input_sha256": input_sha256,
        "summary": enriched_summary,
        "data": dict(data),
        "findings": normalized_findings,
        "merkle_root_sha384": merkle_root,
        "receipt_sha384": receipt_sha384,
        "constitutional": dict(CONSTITUTIONAL_ADVISORY),
    }


def format_json(report: Mapping[str, Any], *, indent: int = 2) -> str:
    """Render report as deterministic pretty JSON."""
    return json.dumps(report, indent=indent, sort_keys=True, ensure_ascii=True)


def format_markdown(report: Mapping[str, Any]) -> str:
    """Render report as clean GitHub-flavored Markdown."""
    lines: list[str] = [
        f"# esim-sgp22-lint Report (`{report.get('kind', 'unknown')}`)",
        "",
        f"- **Source**: `{report.get('source', '<unknown>')}`",
        f"- **Contract**: `{report.get('contract', CONTRACT)}`",
        f"- **Redacted**: `{report.get('redacted', False)}`",
        f"- **Input SHA-256**: `{report.get('input_sha256', '')}`",
        f"- **Merkle Root SHA-384**: `{report.get('merkle_root_sha384', '')}`",
        f"- **Receipt SHA-384**: `{report.get('receipt_sha384', '')}`",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "| :--- | :--- |",
    ]
    summary = report.get("summary", {})
    for key, val in summary.items():
        if key == "severity_counts" and isinstance(val, Mapping):
            formatted = ", ".join(f"{k}={v}" for k, v in val.items() if v) or "none"
            lines.append(f"| `{key}` | `{formatted}` |")
        else:
            lines.append(f"| `{key}` | `{val}` |")

    findings = report.get("findings", [])
    lines.extend(["", f"## Findings ({len(findings)})", ""])
    if not findings:
        lines.append("No defensive findings reported.")
    else:
        lines.append("| Severity | Code | Message |")
        lines.append("| :--- | :--- | :--- |")
        for item in findings:
            sev = str(item.get("severity", "INFO"))
            code = str(item.get("code", "INFO"))
            msg = str(item.get("message", "")).replace("|", "\\|")
            lines.append(f"| **{sev}** | `{code}` | {msg} |")

    lines.extend([
        "",
        "> Advisory only (`read_only=true`, `network_access=false`, `external_actions=0`).",
    ])
    return "\n".join(lines)


def format_terminal(report: Mapping[str, Any], *, color: bool = True) -> str:
    """Render report as readable terminal output with optional ANSI colors."""
    def _style(text: str, ansi: str) -> str:
        if not color:
            return text
        return f"{ansi}{text}{_ANSI_RESET}"

    kind = str(report.get("kind", "unknown"))
    source = str(report.get("source", "<unknown>"))
    receipt = str(report.get("receipt_sha384", ""))
    merkle = str(report.get("merkle_root_sha384", ""))
    summary = report.get("summary", {})
    findings = report.get("findings", [])

    header = _style(f"[esim-sgp22-lint :: {kind}]", _ANSI_BOLD)
    lines = [
        f"{header} source={source} redacted={report.get('redacted', False)}",
        _style(f"  receipt_sha384 : {receipt[:32]}... (merkle={merkle[:16]}...)", _ANSI_DIM),
    ]

    sev_counts = summary.get("severity_counts", {})
    if isinstance(sev_counts, Mapping):
        sev_str = " ".join(f"{k}={v}" for k, v in sev_counts.items())
        lines.append(f"  severities     : {sev_str}")

    for key, val in summary.items():
        if key in ("severity_counts", "finding_count", "has_errors"):
            continue
        lines.append(f"  {key:<14} : {val}")

    if not findings:
        lines.append(_style("  No findings.", _ANSI_COLORS["INFO"]))
    else:
        lines.append(f"  Findings ({len(findings)}):")
        for item in findings:
            sev = str(item.get("severity", "INFO")).upper()
            code = str(item.get("code", "INFO"))
            msg = str(item.get("message", ""))
            tag = _style(f"[{sev}]", _ANSI_COLORS.get(sev, ""))
            lines.append(f"    {tag} {code}: {msg}")

    return "\n".join(lines)
