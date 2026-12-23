"""Read-only offline parser for Android `dumpsys euicc` and `dumpsys isub` captures.

Extracts LPA service binding, eUICC card/port/MEP capabilities, embedded profile
records, and active/inactive subscription states without touching ADB or hardware.
"""

from __future__ import annotations

from pathlib import Path
import re
from typing import Any

from .receipt import build_report, canonical_json, sha256_hex

MAX_DUMPSYS_BYTES: int = 16 * 1024 * 1024

_LPA_PKG_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:mActiveLpa|activeLpa|EuiccService|LPA\s+package)[^=\n]*[=:]\s*([^\s,}\]]+)", re.IGNORECASE),
    re.compile(r"ComponentInfo\{([A-Za-z0-9_.\-/]+)\}"),
    re.compile(r"ServiceRecord\{[^\n]*\s([A-Za-z0-9_.]+/[A-Za-z0-9_.$]+)\}"),
)

_KV_TOKEN_RE = re.compile(
    r"(?P<key>[A-Za-z_][A-Za-z0-9_]*)=(?P<val>\"[^\"]*\"|'[^']*'|\[[^\]]*\]|[^,}\)\n]+)"
)
_EID_LINE_RE = re.compile(r"\b(?:eid|mEid|cardId)\s*[=:]\s*([0-9A-Fa-f]{16,32})\b", re.IGNORECASE)
_IMSI_RE = re.compile(r"\b(?:imsi|subscriberId)\s*[=:]\s*([0-9]{14,16})\b", re.IGNORECASE)
_MEP_RE = re.compile(r"\b(?:isMultipleEnabledProfilesSupported|mepSupported|MEP)\s*[=:]\s*(true|false|yes|no|1|0)\b", re.IGNORECASE)
_ERROR_LINE_RE = re.compile(r"\b(?:ERROR|Exception|SecurityException|RemoteException|BIND_FAILED|UNBOUND)\b")

_SENSITIVE_FIELDS: frozenset[str] = frozenset({
    "iccid",
    "iccid_raw",
    "eid",
    "imsi",
    "number",
    "phonenumber",
    "subscriberid",
})


def _redact_id(value: str, label: str) -> str:
    clean = value.strip()
    if not clean or clean.lower() in ("null", "none", "n/a", "<redacted>"):
        return clean
    digest = sha256_hex(clean.encode("utf-8"))[:10]
    return f"[REDACTED:{label}:len={len(clean)}:sha256={digest}]"


def _strip_quotes(val: str) -> str:
    s = val.strip()
    if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'")):
        return s[1:-1]
    return s


def _parse_kv_map(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for match in _KV_TOKEN_RE.finditer(text):
        key = match.group("key").strip()
        val = _strip_quotes(match.group("val").strip())
        out[key] = val
    return out


def _normalize_profile_state(raw: str | None) -> str:
    if not raw:
        return "UNKNOWN"
    up = raw.strip().upper()
    if up in ("1", "ENABLED", "PROFILE_STATE_ENABLED", "ACTIVE"):
        return "ENABLED"
    if up in ("0", "DISABLED", "PROFILE_STATE_DISABLED", "INACTIVE"):
        return "DISABLED"
    return up


def _normalize_profile_class(raw: str | None) -> str:
    if not raw:
        return "UNKNOWN"
    up = raw.strip().upper()
    mapping = {
        "0": "TESTING",
        "TEST": "TESTING",
        "TESTING": "TESTING",
        "PROFILE_CLASS_TESTING": "TESTING",
        "1": "PROVISIONING",
        "PROVISIONING": "PROVISIONING",
        "PROFILE_CLASS_PROVISIONING": "PROVISIONING",
        "2": "OPERATIONAL",
        "OPERATIONAL": "OPERATIONAL",
        "PROFILE_CLASS_OPERATIONAL": "OPERATIONAL",
    }
    return mapping.get(up, up)


def _normalize_bool(raw: str | None) -> bool | None:
    if raw is None:
        return None
    low = raw.strip().lower()
    if low in ("true", "1", "yes"):
        return True
    if low in ("false", "0", "no"):
        return False
    return None


def _matches_filter(record: dict[str, Any], needle: str) -> bool:
    low_needle = needle.lower()
    for field in ("carrier_name", "display_name", "profile_name", "service_provider_name", "nickname"):
        val = record.get(field)
        if isinstance(val, str) and low_needle in val.lower():
            return True
    return False


def parse_euicc_dumpsys(
    text: str,
    *,
    name_filter: str | None = None,
    redact: bool = False,
    source: str = "<memory>",
) -> dict[str, Any]:
    """Parse Android `dumpsys euicc` and/or `dumpsys isub` text capture offline."""
    raw_bytes = text.encode("utf-8", errors="replace")
    if len(raw_bytes) > MAX_DUMPSYS_BYTES:
        raise ValueError(f"dumpsys capture exceeds bounded size limit ({MAX_DUMPSYS_BYTES} bytes).")

    lpa_packages: list[str] = []
    cards: list[dict[str, Any]] = []
    profiles: list[dict[str, Any]] = []
    subscriptions: list[dict[str, Any]] = []
    error_lines: list[dict[str, Any]] = []
    eids_found: list[str] = []
    imsis_found: int = 0
    mep_supported: bool | None = None
    in_active_sub_section = False
    in_all_sub_section = False

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue

        low = line.lower()
        if "active sub info list" in low or "active subscription" in low:
            in_active_sub_section = True
            in_all_sub_section = False
        elif "all sub info list" in low or "all subscription" in low:
            in_active_sub_section = False
            in_all_sub_section = True

        # Extract LPA package/component bindings
        for pat in _LPA_PKG_PATTERNS:
            for match in pat.finditer(line):
                candidate = match.group(1).strip().rstrip(";,)")
                if candidate.startswith("ComponentInfo{"):
                    candidate = candidate[len("ComponentInfo{") :].rstrip("}")
                if "." in candidate and candidate not in lpa_packages:
                    lpa_packages.append(candidate)

        # Detect MEP capability
        mep_match = _MEP_RE.search(line)
        if mep_match:
            mep_supported = _normalize_bool(mep_match.group(1))

        # Detect raw EIDs and IMSIs
        for eid_match in _EID_LINE_RE.finditer(line):
            eid_val = eid_match.group(1).upper()
            if len(eid_val) >= 16 and eid_val not in eids_found:
                eids_found.append(eid_val)

        if _IMSI_RE.search(line):
            imsis_found += 1

        # Detect diagnostic errors/exceptions (store redacted snippet only)
        if _ERROR_LINE_RE.search(line) and "error=0" not in low and "lasterror=0" not in low:
            snippet = line[:160]
            if redact:
                snippet = re.sub(r"\b[0-9]{14,32}\b", "[REDACTED:DIGITS]", snippet)
            error_lines.append({"line": line_no, "snippet": snippet})

        # Extract eUICC card / port descriptors
        if any(tok in line for tok in ("UiccCardInfo", "UiccSlotInfo", "UiccPortInfo", "EuiccCard")) and "=" in line:
            kv = _parse_kv_map(line)
            if kv:
                card_id_raw = kv.get("cardId") or kv.get("mCardId") or ""
                eid_raw = kv.get("eid") or kv.get("mEid") or (card_id_raw if len(card_id_raw) >= 16 else "")
                card_entry: dict[str, Any] = {
                    "line": line_no,
                    "card_id": _redact_id(card_id_raw, "card_id") if (redact and len(card_id_raw) >= 12) else card_id_raw,
                    "eid": _redact_id(eid_raw, "eid") if redact else eid_raw,
                    "slot_index": kv.get("slotIndex") or kv.get("mSlotIndex") or kv.get("physicalSlotIndex"),
                    "port_index": kv.get("portIndex") or kv.get("mPortIndex"),
                    "card_state": kv.get("cardState") or kv.get("mCardState"),
                    "is_euicc": _normalize_bool(kv.get("isEuicc") or kv.get("mIsEuicc")),
                    "is_removable": _normalize_bool(kv.get("isRemovable") or kv.get("mIsRemovable")),
                    "is_mep_supported": _normalize_bool(kv.get("isMultipleEnabledProfilesSupported")),
                }
                cards.append(card_entry)

        # Extract EuiccProfileInfo records
        if ("EuiccProfileInfo" in line or "ProfileInfo" in line) and "=" in line:
            kv = _parse_kv_map(line)
            if kv:
                iccid_raw = kv.get("iccid") or kv.get("iccId") or kv.get("mIccid") or ""
                prof = {
                    "line": line_no,
                    "iccid": _redact_id(iccid_raw, "iccid") if redact else iccid_raw,
                    "nickname": kv.get("nickname") or kv.get("mNickname") or "",
                    "service_provider_name": kv.get("serviceProviderName") or kv.get("mServiceProviderName") or "",
                    "profile_name": kv.get("profileName") or kv.get("mProfileName") or "",
                    "state": _normalize_profile_state(kv.get("state") or kv.get("mState")),
                    "profile_class": _normalize_profile_class(kv.get("profileClass") or kv.get("mProfileClass")),
                    "access_rules_present": "accessRules" in kv or "mAccessRules" in kv,
                }
                profiles.append(prof)

        # Extract SubscriptionInfo records (dumpsys isub)
        if (
            ("SubscriptionInfo" in line or "SubscriptionRecord" in line or ("iccId=" in line and "simSlotIndex=" in line))
            and "=" in line
            and "EuiccProfileInfo" not in line
        ):
            kv = _parse_kv_map(line)
            if kv:
                iccid_raw = kv.get("iccId") or kv.get("iccid") or ""
                slot_raw = kv.get("simSlotIndex") or kv.get("slotIndex") or "-1"
                is_active = in_active_sub_section or (
                    not in_all_sub_section and slot_raw not in ("-1", "null", "")
                )
                if slot_raw not in ("-1", "null", "") and slot_raw.lstrip("-").isdigit() and int(slot_raw) >= 0:
                    is_active = True
                elif slot_raw == "-1":
                    is_active = False

                card_raw = kv.get("cardId") or kv.get("cardString") or ""
                sub = {
                    "line": line_no,
                    "subscription_id": kv.get("id") or kv.get("subId"),
                    "iccid": _redact_id(iccid_raw, "iccid") if redact else iccid_raw,
                    "sim_slot_index": slot_raw,
                    "port_index": kv.get("portIndex"),
                    "display_name": kv.get("displayName") or "",
                    "carrier_name": kv.get("carrierName") or "",
                    "is_embedded": _normalize_bool(kv.get("isEmbedded")),
                    "is_active": is_active,
                    "card_id": _redact_id(card_raw, "card_id") if (redact and len(card_raw) >= 12) else card_raw,
                    "mcc": kv.get("mcc") or kv.get("mcc_string"),
                    "mnc": kv.get("mnc") or kv.get("mnc_string"),
                }
                if "number" in kv:
                    sub["number"] = _redact_id(kv["number"], "phone") if redact else kv["number"]
                subscriptions.append(sub)

    # Apply optional --filter
    filtered_profiles = [p for p in profiles if _matches_filter(p, name_filter)] if name_filter else profiles
    filtered_subs = [s for s in subscriptions if _matches_filter(s, name_filter)] if name_filter else subscriptions

    enabled_profiles = [p for p in filtered_profiles if p["state"] == "ENABLED"]
    disabled_profiles = [p for p in filtered_profiles if p["state"] == "DISABLED"]
    active_subs = [s for s in filtered_subs if s["is_active"]]
    inactive_subs = [s for s in filtered_subs if not s["is_active"]]
    embedded_subs = [s for s in filtered_subs if s["is_embedded"] is True]

    findings: list[dict[str, Any]] = []
    if not text.strip():
        findings.append({
            "severity": "MEDIUM",
            "code": "EUICC_EMPTY_CAPTURE",
            "message": "Provided dumpsys capture is empty.",
        })
    if not lpa_packages:
        findings.append({
            "severity": "LOW",
            "code": "EUICC_NO_LPA_PACKAGE",
            "message": "No bound LPA service package detected in this capture (ensure `dumpsys euicc` output is included).",
        })
    else:
        findings.append({
            "severity": "INFO",
            "code": "EUICC_LPA_BOUND",
            "message": "Detected LPA package(s): " + ", ".join(lpa_packages),
        })

    if len(enabled_profiles) > 1 and mep_supported is False:
        findings.append({
            "severity": "MEDIUM",
            "code": "EUICC_MULTI_ENABLED_WITHOUT_MEP",
            "message": f"{len(enabled_profiles)} profiles report ENABLED while MEP support is false.",
        })
    elif mep_supported is True:
        findings.append({
            "severity": "INFO",
            "code": "EUICC_MEP_SUPPORTED",
            "message": "Multiple Enabled Profiles (MEP) support reported true.",
        })

    for prof in filtered_profiles:
        if prof["profile_class"] == "TESTING":
            findings.append({
                "severity": "LOW",
                "code": "EUICC_TEST_PROFILE_PRESENT",
                "message": f"Embedded profile at line {prof['line']} has profileClass=TESTING.",
            })

    if error_lines:
        findings.append({
            "severity": "MEDIUM",
            "code": "EUICC_DIAGNOSTIC_ERRORS",
            "message": f"Detected {len(error_lines)} error/exception line(s) in dumpsys capture.",
        })

    has_sensitive = bool(eids_found or imsis_found or any(p.get("iccid") for p in profiles) or any(s.get("iccid") for s in subscriptions))
    if has_sensitive and not redact:
        findings.append({
            "severity": "LOW",
            "code": "EUICC_UNREDACTED_IDENTIFIERS",
            "message": "Capture contains subscriber/device identifiers (ICCID/EID/IMSI); re-run with --redact before sharing.",
        })

    eids_out = [_redact_id(e, "eid") for e in eids_found] if redact else eids_found

    summary = {
        "lpa_package_count": len(lpa_packages),
        "card_count": len(cards),
        "mep_supported": mep_supported,
        "profile_count": len(filtered_profiles),
        "enabled_profile_count": len(enabled_profiles),
        "disabled_profile_count": len(disabled_profiles),
        "subscription_count": len(filtered_subs),
        "active_subscription_count": len(active_subs),
        "inactive_subscription_count": len(inactive_subs),
        "embedded_subscription_count": len(embedded_subs),
        "filter_applied": name_filter or "",
    }

    leaves = [
        f"input:{sha256_hex(raw_bytes)}",
        canonical_json(summary),
        *(canonical_json(f) for f in findings),
    ]
    return build_report(
        kind="euicc",
        source=source,
        input_sha256=sha256_hex(raw_bytes),
        redacted=redact,
        summary=summary,
        data={
            "lpa_packages": lpa_packages,
            "eids": eids_out,
            "cards": cards,
            "profiles": filtered_profiles,
            "subscriptions": filtered_subs,
            "diagnostic_errors": error_lines,
        },
        findings=findings,
        merkle_leaves=leaves,
    )


def inspect_euicc_file(
    path: str | Path,
    *,
    name_filter: str | None = None,
    redact: bool = False,
) -> dict[str, Any]:
    """Read and parse an offline Android `dumpsys euicc` / `dumpsys isub` text file."""
    target = Path(path)
    if not target.is_file():
        raise FileNotFoundError(f"dumpsys file not found: {target}")
    raw = target.read_bytes()
    if len(raw) > MAX_DUMPSYS_BYTES:
        raise ValueError(f"dumpsys file exceeds bounded size limit ({MAX_DUMPSYS_BYTES} bytes).")
    text = raw.decode("utf-8", errors="replace")
    return parse_euicc_dumpsys(text, name_filter=name_filter, redact=redact, source=str(target))
