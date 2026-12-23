"""GSMA SGP.22 LPA Activation Code parser and defensive linter.

Format per GSMA SGP.22 Section 4.1:
  LPA:1$<SM-DP+ Address>$<MatchingID>[$<SM-DP+ OID>[$<ConfirmationCodeRequiredFlag>]]

Strictly read-only and offline: validates FQDN syntax, TLS/scheme hygiene,
OID structure, MatchingID safety, confirmation flag rules, and QR readiness.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path
import re
from typing import Any

from .receipt import build_report, canonical_json, sha256_hex

MAX_LPA_FILE_BYTES: int = 2 * 1024 * 1024
MAX_MATCHING_ID_LEN: int = 255
QR_BYTE_CAPACITY_L_V40: int = 2953
QR_ALPHANUMERIC_RE = re.compile(r"^[0-9A-Z $%*+\-./:]+$")
FQDN_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
OID_ARC_RE = re.compile(r"^(?:0|[1-9][0-9]*)$")
GSMA_RSP_OID_PREFIX = "2.23.146.1"

_SYNTHETIC_SUFFIXES: tuple[str, ...] = (
    ".invalid",
    ".test",
    ".example",
    ".localhost",
    ".local",
)
_SYNTHETIC_HOSTS: frozenset[str] = frozenset({
    "localhost",
    "example.com",
    "example.org",
    "example.net",
})


def _redact_secret(value: str, label: str = "matching_id") -> str:
    if not value:
        return ""
    digest = sha256_hex(value.encode("utf-8"))[:12]
    return f"[REDACTED:{label}:len={len(value)}:sha256={digest}]"


def _validate_oid(oid: str) -> tuple[bool, str]:
    if not oid:
        return True, ""
    parts = oid.split(".")
    if len(parts) < 2:
        return False, "OID must contain at least two numeric arcs (e.g., 2.23.146.1)."
    for part in parts:
        if not OID_ARC_RE.match(part):
            return False, f"OID arc {part!r} is not a canonical non-negative integer without leading zeros."
    first = int(parts[0])
    second = int(parts[1])
    if first not in (0, 1, 2):
        return False, f"First OID arc must be 0, 1, or 2 (got {first})."
    if first in (0, 1) and second >= 40:
        return False, f"Second OID arc must be < 40 when first arc is {first} (got {second})."
    return True, ""


def _split_host_port(raw_host: str) -> tuple[str, int | None, str | None]:
    """Split optional host:port or [ipv6]:port safely without network calls."""
    if raw_host.startswith("["):
        end = raw_host.find("]")
        if end == -1:
            return raw_host, None, "Unclosed IPv6 bracket in SM-DP+ address."
        host = raw_host[1:end]
        rest = raw_host[end + 1 :]
        if not rest:
            return host, None, None
        if not rest.startswith(":"):
            return host, None, f"Unexpected trailing characters after IPv6 literal: {rest!r}."
        port_str = rest[1:]
        if not port_str.isdigit():
            return host, None, f"Non-numeric port in SM-DP+ address: {port_str!r}."
        port = int(port_str)
        if not (1 <= port <= 65535):
            return host, port, f"Port out of TCP range 1..65535: {port}."
        return host, port, None

    # Unbracketed IPv6 literal (multiple colons)
    if raw_host.count(":") > 1:
        return raw_host, None, None

    if ":" in raw_host:
        host, port_str = raw_host.rsplit(":", 1)
        if not port_str.isdigit():
            return host, None, f"Non-numeric port in SM-DP+ address: {port_str!r}."
        port = int(port_str)
        if not (1 <= port <= 65535):
            return host, port, f"Port out of TCP range 1..65535: {port}."
        return host, port, None

    return raw_host, None, None


def _is_ip_literal(host: str) -> str | None:
    try:
        addr = ipaddress.ip_address(host)
        return f"IPv{addr.version}"
    except ValueError:
        return None


def _validate_fqdn(host: str) -> tuple[bool, str]:
    normalized = host.rstrip(".")
    if not normalized or len(normalized) > 253:
        return False, f"SM-DP+ hostname length must be 1..253 bytes (got {len(normalized)})."
    labels = normalized.split(".")
    if len(labels) < 2:
        return False, f"SM-DP+ hostname {host!r} must be a multi-label FQDN."
    for label in labels:
        if not FQDN_LABEL_RE.match(label):
            return False, f"Invalid DNS label {label!r} in SM-DP+ hostname {host!r}."
    if labels[-1].isdigit():
        return False, f"TLD label {labels[-1]!r} cannot be all-numeric."
    return True, ""


def _assess_qr_readiness(raw_code: str) -> dict[str, Any]:
    byte_len = len(raw_code.encode("utf-8"))
    is_ascii = raw_code.isascii()
    alnum_compatible = bool(QR_ALPHANUMERIC_RE.match(raw_code))
    if alnum_compatible:
        mode = "alphanumeric"
        if byte_len <= 47:
            est_version = "V2-V3 (ECC M)"
        elif byte_len <= 122:
            est_version = "V4-V6 (ECC M)"
        elif byte_len <= 270:
            est_version = "V7-V10 (ECC M)"
        else:
            est_version = "V11+ (ECC M)"
    else:
        mode = "byte"
        if byte_len <= 64:
            est_version = "V3-V4 (ECC M)"
        elif byte_len <= 154:
            est_version = "V5-V8 (ECC M)"
        elif byte_len <= 332:
            est_version = "V9-V12 (ECC M)"
        else:
            est_version = "V13+ (ECC M)"

    return {
        "byte_length": byte_len,
        "is_ascii": is_ascii,
        "qr_encoding_mode": mode,
        "estimated_qr_version": est_version,
        "fits_qr_v40": byte_len <= QR_BYTE_CAPACITY_L_V40,
        "camera_friendly": is_ascii and byte_len <= 256,
    }


def _lint_single_record(raw_code: str, *, redact: bool = False, line_number: int | None = None) -> dict[str, Any]:
    code = raw_code.strip()
    findings: list[dict[str, Any]] = []

    def add(severity: str, fcode: str, message: str) -> None:
        item: dict[str, Any] = {
            "severity": severity,
            "code": fcode,
            "message": message,
        }
        if line_number is not None:
            item["line"] = line_number
        findings.append(item)

    if not code:
        add("ERROR", "LPA_EMPTY_INPUT", "Activation code is empty.")
        return {
            "activation_code": "",
            "valid_syntax": False,
            "fields": {},
            "qr_readiness": _assess_qr_readiness(""),
            "findings": findings,
        }

    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in code):
        add("HIGH", "LPA_CONTROL_CHARS", "Activation code contains ASCII control characters.")

    if not code.isascii():
        add("MEDIUM", "LPA_NON_ASCII", "Activation code contains non-ASCII characters; SGP.22 QR payloads should be printable ASCII.")

    parts = code.split("$")
    prefix = parts[0]
    version: str | None = None

    if not prefix.upper().startswith("LPA:"):
        add("ERROR", "LPA_MISSING_PREFIX", "Missing required GSMA SGP.22 'LPA:1$' prefix.")
    else:
        if not prefix.startswith("LPA:"):
            add("MEDIUM", "LPA_LOWERCASE_PREFIX", f"Prefix {prefix!r} should use uppercase 'LPA:1' per GSMA SGP.22.")
        version = prefix[4:]
        if version != "1":
            add("ERROR", "LPA_UNSUPPORTED_VERSION", f"Expected activation code format version '1', got {version!r}.")

    if len(parts) < 3:
        add(
            "ERROR",
            "LPA_TOO_FEW_FIELDS",
            f"Expected at least 3 '$'-delimited fields (LPA:1$SM-DP+$MatchingID), got {len(parts)}.",
        )
    elif len(parts) > 5:
        add(
            "ERROR",
            "LPA_TOO_MANY_FIELDS",
            f"Expected at most 5 '$'-delimited fields per GSMA SGP.22, got {len(parts)}.",
        )

    raw_smdp = parts[1] if len(parts) >= 2 else ""
    raw_matching_id = parts[2] if len(parts) >= 3 else ""
    raw_oid = parts[3] if len(parts) >= 4 else ""
    raw_confirm = parts[4] if len(parts) >= 5 else ""

    # 1. SM-DP+ address checks
    smdp_host = raw_smdp
    smdp_port: int | None = None
    smdp_is_fqdn = False
    smdp_ip_version: str | None = None

    if not raw_smdp:
        add("ERROR", "LPA_EMPTY_SMDP", "SM-DP+ address (field 2) is empty.")
    else:
        low_smdp = raw_smdp.lower()
        if "://" in raw_smdp:
            scheme, rest = raw_smdp.split("://", 1)
            if scheme.lower() == "http":
                add(
                    "HIGH",
                    "LPA_NON_TLS_SCHEME",
                    "SM-DP+ address specifies plaintext 'http://'; GSMA SGP.22 mandates bare FQDN over TLS (HTTPS).",
                )
            else:
                add(
                    "ERROR",
                    "LPA_SCHEME_INCLUDED",
                    f"SM-DP+ address must be a bare FQDN without URI scheme '{scheme}://'.",
                )
            smdp_host = rest
        elif low_smdp.startswith("http:") or low_smdp.startswith("https:"):
            add("HIGH", "LPA_MALFORMED_SCHEME", "SM-DP+ address contains a malformed URI scheme prefix.")

        if "@" in smdp_host:
            add("HIGH", "LPA_USERINFO_IN_SMDP", "SM-DP+ address contains embedded userinfo ('@').")
            smdp_host = smdp_host.rsplit("@", 1)[-1]

        if any(sep in smdp_host for sep in ("/", "?", "#")):
            add("ERROR", "LPA_PATH_OR_QUERY_IN_SMDP", "SM-DP+ address must not include URI path, query, or fragment.")
            smdp_host = re.split(r"[/?#]", smdp_host, maxsplit=1)[0]

        if any(ch.isspace() for ch in smdp_host):
            add("ERROR", "LPA_WHITESPACE_IN_SMDP", "SM-DP+ address contains whitespace.")

        host_only, smdp_port, port_err = _split_host_port(smdp_host)
        smdp_host = host_only
        if port_err:
            add("ERROR", "LPA_INVALID_PORT", port_err)
        elif smdp_port is not None and smdp_port != 443:
            add("LOW", "LPA_NON_STANDARD_PORT", f"SM-DP+ address uses non-default port {smdp_port} (standard RSP TLS port is 443).")

        smdp_ip_version = _is_ip_literal(smdp_host)
        if smdp_ip_version is not None:
            add(
                "HIGH",
                "LPA_IP_LITERAL_SMDP",
                f"SM-DP+ address {smdp_host!r} is an {smdp_ip_version} literal; GSMA SGP.22 requires an FQDN for TLS X.509 validation.",
            )
        else:
            ok_fqdn, fqdn_err = _validate_fqdn(smdp_host)
            smdp_is_fqdn = ok_fqdn
            if not ok_fqdn:
                add("ERROR", "LPA_INVALID_FQDN", fqdn_err)
            else:
                low_host = smdp_host.lower().rstrip(".")
                if low_host in _SYNTHETIC_HOSTS or any(low_host.endswith(sfx) for sfx in _SYNTHETIC_SUFFIXES):
                    add(
                        "INFO",
                        "LPA_SYNTHETIC_OR_LOCAL_HOST",
                        f"SM-DP+ hostname {smdp_host!r} uses a reserved/synthetic or local domain.",
                    )

    # 2. MatchingID hygiene
    if not raw_matching_id:
        add(
            "INFO",
            "LPA_EMPTY_MATCHING_ID",
            "MatchingID (field 3) is empty (valid only for default SM-DP+ / SM-DS discovery flows).",
        )
    else:
        if len(raw_matching_id) > MAX_MATCHING_ID_LEN:
            add(
                "MEDIUM",
                "LPA_MATCHING_ID_TOO_LONG",
                f"MatchingID exceeds {MAX_MATCHING_ID_LEN} characters ({len(raw_matching_id)} chars).",
            )
        if any(ch.isspace() for ch in raw_matching_id):
            add("MEDIUM", "LPA_MATCHING_ID_WHITESPACE", "MatchingID contains whitespace characters.")
        if any(ch in raw_matching_id for ch in (";", "'", '"', "<", ">", "\\")):
            add("MEDIUM", "LPA_MATCHING_ID_UNSAFE_CHARS", "MatchingID contains shell/markup metacharacters.")

    # 3. Optional SM-DP+ OID
    oid_valid = True
    if raw_oid:
        oid_valid, oid_err = _validate_oid(raw_oid)
        if not oid_valid:
            add("ERROR", "LPA_MALFORMED_OID", oid_err)
        elif raw_oid == GSMA_RSP_OID_PREFIX or raw_oid.startswith(GSMA_RSP_OID_PREFIX + "."):
            add("INFO", "LPA_GSMA_RSP_OID", f"SM-DP+ OID {raw_oid} matches GSMA RSP OID subtree ({GSMA_RSP_OID_PREFIX}).")

    # 4. Optional ConfirmationCodeRequiredFlag
    confirm_required: bool | None = None
    if len(parts) >= 5:
        if raw_confirm == "":
            confirm_required = False
        elif raw_confirm == "1":
            confirm_required = True
            add("INFO", "LPA_CONFIRMATION_CODE_REQUIRED", "ConfirmationCodeRequiredFlag=1; LPA must prompt user for confirmation code.")
        else:
            add(
                "MEDIUM",
                "LPA_INVALID_CONFIRMATION_FLAG",
                f"ConfirmationCodeRequiredFlag must be empty or '1' per GSMA SGP.22 (got {raw_confirm!r}).",
            )

    # 5. QR readiness
    qr = _assess_qr_readiness(code)
    if not qr["fits_qr_v40"]:
        add("HIGH", "LPA_QR_OVERSIZE", f"Activation code ({qr['byte_length']} bytes) exceeds QR Version 40 capacity.")
    elif not qr["camera_friendly"]:
        add("LOW", "LPA_QR_DENSE", f"Activation code ({qr['byte_length']} bytes) produces a dense QR symbol ({qr['estimated_qr_version']}).")

    has_error = any(f["severity"] in ("ERROR", "HIGH") for f in findings)

    display_matching = _redact_secret(raw_matching_id, "matching_id") if redact else raw_matching_id
    if redact and raw_matching_id:
        display_parts = list(parts)
        if len(display_parts) >= 3:
            display_parts[2] = display_matching
        display_code = "$".join(display_parts)
    else:
        display_code = code

    return {
        "activation_code": display_code,
        "valid_syntax": not has_error,
        "fields": {
            "prefix": prefix,
            "format_version": version,
            "smdp_address": smdp_host,
            "smdp_port": smdp_port,
            "smdp_is_fqdn": smdp_is_fqdn,
            "smdp_ip_version": smdp_ip_version,
            "matching_id": display_matching,
            "matching_id_length": len(raw_matching_id),
            "smdp_oid": raw_oid or None,
            "oid_valid": oid_valid if raw_oid else None,
            "confirmation_code_required": confirm_required,
        },
        "qr_readiness": qr,
        "findings": findings,
    }


def lint_lpa_code(
    code: str,
    *,
    redact: bool = False,
    source: str = "<inline>",
) -> dict[str, Any]:
    """Parse and lint a single GSMA SGP.22 LPA activation code string."""
    raw_bytes = code.encode("utf-8", errors="replace")
    record = _lint_single_record(code, redact=redact)
    findings = record.pop("findings")
    summary = {
        "records_inspected": 1,
        "valid_count": 1 if record["valid_syntax"] else 0,
        "invalid_count": 0 if record["valid_syntax"] else 1,
        "smdp_address": record["fields"].get("smdp_address") or "",
        "qr_mode": record["qr_readiness"]["qr_encoding_mode"],
    }
    return build_report(
        kind="lpa",
        source=source,
        input_sha256=sha256_hex(raw_bytes),
        redacted=redact,
        summary=summary,
        data={"records": [record]},
        findings=findings,
    )


def lint_lpa_input(
    code_or_path: str | Path,
    *,
    redact: bool = False,
) -> dict[str, Any]:
    """Lint either an inline LPA string or a file containing one activation code per line."""
    if isinstance(code_or_path, Path):
        if not code_or_path.is_file():
            raise FileNotFoundError(f"LPA input file not found: {code_or_path}")
        raw_bytes = code_or_path.read_bytes()
        if len(raw_bytes) > MAX_LPA_FILE_BYTES:
            raise ValueError(f"LPA file exceeds bounded size limit ({MAX_LPA_FILE_BYTES} bytes).")
        text = raw_bytes.decode("utf-8", errors="replace")
        source = str(code_or_path)
    else:
        text_arg = str(code_or_path)
        candidate = Path(text_arg)
        if not text_arg.upper().startswith("LPA:") and "\n" not in text_arg and candidate.is_file():
            raw_bytes = candidate.read_bytes()
            if len(raw_bytes) > MAX_LPA_FILE_BYTES:
                raise ValueError(f"LPA file exceeds bounded size limit ({MAX_LPA_FILE_BYTES} bytes).")
            text = raw_bytes.decode("utf-8", errors="replace")
            source = str(candidate)
        else:
            return lint_lpa_code(text_arg, redact=redact, source="<inline>")

    records: list[dict[str, Any]] = []
    all_findings: list[dict[str, Any]] = []
    leaves: list[str] = [f"input:{sha256_hex(raw_bytes)}"]

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        rec = _lint_single_record(stripped, redact=redact, line_number=line_no)
        rec["line"] = line_no
        rec_findings = rec.pop("findings")
        records.append(rec)
        all_findings.extend(rec_findings)
        leaves.append(canonical_json({"line": line_no, "valid": rec["valid_syntax"], "findings": rec_findings}))

    if not records:
        all_findings.append({
            "severity": "MEDIUM",
            "code": "LPA_NO_RECORDS",
            "message": "Input file contained no non-comment activation code lines.",
        })

    valid_count = sum(1 for r in records if r["valid_syntax"])
    summary = {
        "records_inspected": len(records),
        "valid_count": valid_count,
        "invalid_count": len(records) - valid_count,
    }
    return build_report(
        kind="lpa",
        source=source,
        input_sha256=sha256_hex(raw_bytes),
        redacted=redact,
        summary=summary,
        data={"records": records},
        findings=all_findings,
        merkle_leaves=leaves,
    )
