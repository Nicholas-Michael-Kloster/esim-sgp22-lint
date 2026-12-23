"""Pure-stdlib bounded ASN.1 BER-TLV and GSMA SGP.22 metadata decoder.

Safely decodes single-byte and multi-byte tags, definite short/long lengths,
and indefinite lengths under strict byte, depth, and node caps. Supports
optional PII redaction for ICCID, EID, and sensitive profile metadata tags.
"""

from __future__ import annotations

from collections import Counter
import math
from pathlib import Path
import re
from typing import Any, Sequence

from .receipt import build_report, canonical_json, sha256_hex

MAX_INPUT_BYTES: int = 8 * 1024 * 1024
MAX_TLV_DEPTH: int = 24
MAX_TLV_NODES: int = 1024

_HEX_STRIP_RE = re.compile(r"(?:0[xX]|[^0-9A-Fa-f])+")
_PURE_HEX_TEXT_RE = re.compile(r"^[0-9A-Fa-f\s:,\-;xX#]+$")

_TAG_CLASSES: tuple[str, ...] = (
    "UNIVERSAL",
    "APPLICATION",
    "CONTEXT_SPECIFIC",
    "PRIVATE",
)

_SGP22_TAG_NAMES: dict[str, str] = {
    "02": "INTEGER",
    "03": "BIT_STRING",
    "04": "OCTET_STRING",
    "05": "NULL",
    "06": "OBJECT_IDENTIFIER",
    "0C": "UTF8String",
    "13": "PrintableString",
    "16": "IA5String",
    "30": "SEQUENCE",
    "31": "SET",
    "4F": "AID / isdpAid",
    "5A": "ICCID / EID",
    "5F20": "CardholderOrProviderName",
    "5F50": "URL / SM-DP+ Address",
    "62": "FCP_Template",
    "80": "ContextTag_0",
    "81": "ContextTag_1",
    "82": "ContextTag_2",
    "83": "ContextTag_3",
    "84": "DF_Name / ContextTag_4",
    "85": "ContextTag_5",
    "86": "ContextTag_6",
    "87": "ContextTag_7",
    "88": "ContextTag_8",
    "90": "profileNickname",
    "91": "serviceProviderName",
    "92": "profileName",
    "93": "iconType",
    "94": "icon",
    "95": "profileClass",
    "96": "notificationConfigurationInfo",
    "97": "profileOwner",
    "98": "dpProprietaryData",
    "99": "profilePolicyRules",
    "9F70": "profileState",
    "A0": "ContextConstructed_0",
    "A1": "ContextConstructed_1",
    "A2": "ContextConstructed_2",
    "A3": "ContextConstructed_3",
    "BF20": "GetEuiccChallengeResponse",
    "BF21": "StoreMetadataRequest",
    "BF22": "EUICCInfo2",
    "BF23": "ProfileInstallationResult",
    "BF25": "ProfileInfoList",
    "BF2D": "GetProfilesInfoResponse",
    "BF2E": "EUICCInfo1",
    "BF36": "BoundProfilePackage",
    "BF37": "InitialiseSecureChannelRequest",
    "BF38": "ConfigureISDPRequest",
    "BF39": "ReplaceSessionKeysRequest",
    "BF3E": "GetEuiccDataResponse",
    "E3": "ProfileInfo",
}

_SENSITIVE_TAGS: frozenset[str] = frozenset({"5A", "90", "91", "92", "98"})

_KNOWN_AIDS: tuple[tuple[str, str], ...] = (
    ("A0000005591010FFFFFFFF8900000100", "GSMA SGP.22 ISD-R"),
    ("A0000005591010FFFFFFFF8900000200", "GSMA SGP.22 ECASD"),
    ("A0000005591010FFFFFFFF8900000D00", "GSMA SGP.22 ISD-P Default"),
    ("A0000005591010", "GSMA SGP.22 RSP Application"),
    ("A0000000871002", "3GPP USIM"),
    ("A0000000871004", "3GPP ISIM"),
    ("A0000000871005", "3GPP CSIM"),
    ("A0000001510000", "GlobalPlatform ISD"),
)

_PROFILE_CLASS_MAP: dict[int, str] = {
    0: "test",
    1: "provisioning",
    2: "operational",
}

_PROFILE_STATE_MAP: dict[int, str] = {
    0: "disabled",
    1: "enabled",
}


def shannon_entropy(data: bytes) -> float:
    """Compute byte-level Shannon entropy in bits/byte (0.0 to 8.0)."""
    if not data:
        return 0.0
    total = len(data)
    counts = Counter(data)
    ent = 0.0
    for count in counts.values():
        p = count / total
        ent -= p * math.log2(p)
    return round(ent, 4)


def identify_aid(aid_hex: str) -> str:
    norm = aid_hex.upper()
    for prefix, label in _KNOWN_AIDS:
        if norm.startswith(prefix):
            return label
    return "unknown_aid"


def luhn_check(digits: str) -> bool:
    """Validate an ITU-T E.118 ICCID digit string with the Luhn algorithm."""
    if len(digits) < 12 or not digits.isdigit():
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        val = int(ch)
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return (total % 10) == 0


def mask_identifier(value: str, *, keep_prefix: int = 4, keep_suffix: int = 4) -> str:
    if not value:
        return ""
    if len(value) <= keep_prefix + keep_suffix:
        return "*" * len(value)
    return value[:keep_prefix] + ("*" * (len(value) - keep_prefix - keep_suffix)) + value[-keep_suffix:]


def decode_iccid_bcd(raw: bytes, *, redact: bool = False) -> dict[str, Any]:
    """Decode swapped-nibble BCD ICCID and validate Luhn check digit."""
    digits: list[str] = []
    malformed_nibbles = False
    for byte in raw:
        lo = byte & 0x0F
        hi = (byte >> 4) & 0x0F
        for nib in (lo, hi):
            if nib <= 9:
                digits.append(str(nib))
            elif nib == 0x0F:
                continue
            else:
                malformed_nibbles = True
    iccid = "".join(digits)
    valid_luhn = luhn_check(iccid)
    masked = mask_identifier(iccid, keep_prefix=6, keep_suffix=4)
    digest = sha256_hex(raw)[:12]

    out: dict[str, Any] = {
        "kind": "ICCID",
        "length": len(iccid),
        "mii": iccid[:2] if len(iccid) >= 2 else "",
        "luhn_valid": valid_luhn,
        "malformed_nibbles": malformed_nibbles,
        "sha256_prefix": digest,
    }
    if redact:
        out["iccid"] = f"[REDACTED:iccid:len={len(iccid)}:sha256={digest}]"
    else:
        out["iccid"] = iccid
        out["iccid_masked"] = masked
    return out


def decode_eid_bcd(raw: bytes, *, redact: bool = False) -> dict[str, Any]:
    """Decode GSMA SGP.22 16-byte (32-digit) EID and validate ISO 7064 Mod 97-10 check digits."""
    hex_str = raw.hex().upper()
    is_numeric = len(hex_str) == 32 and hex_str.isdigit()
    mod97_valid = is_numeric and (int(hex_str) % 97 == 1)
    digest = sha256_hex(raw)[:12]
    out: dict[str, Any] = {
        "kind": "EID",
        "length": len(hex_str),
        "is_32_digits": is_numeric,
        "iso7064_mod97_valid": mod97_valid,
        "sha256_prefix": digest,
    }
    if redact:
        out["eid"] = f"[REDACTED:eid:len={len(hex_str)}:sha256={digest}]"
    else:
        out["eid"] = hex_str
        out["eid_masked"] = mask_identifier(hex_str, keep_prefix=6, keep_suffix=4)
    return out


def decode_oid(raw: bytes) -> tuple[str, bool]:
    """Decode DER OBJECT IDENTIFIER value octets into dotted-decimal form."""
    if not raw:
        return "", False
    first = raw[0]
    arcs: list[int] = [first // 40, first % 40]
    val = 0
    in_arc = False
    truncated = False
    for b in raw[1:]:
        in_arc = True
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            arcs.append(val)
            val = 0
            in_arc = False
    if in_arc:
        truncated = True
        arcs.append(val)
    return ".".join(str(a) for a in arcs), not truncated


def _parse_nodes(
    buf: bytes,
    start: int,
    end: int,
    *,
    depth: int,
    max_depth: int,
    max_nodes: int,
    counter: list[int],
    anomalies: list[dict[str, Any]],
    redact: bool,
    parent_tag: str = "",
) -> list[dict[str, Any]]:
    nodes: list[dict[str, Any]] = []
    pos = start

    while pos < end:
        if counter[0] >= max_nodes:
            anomalies.append({
                "severity": "MEDIUM",
                "code": "TLV_NODE_LIMIT",
                "message": f"Stopped BER-TLV parse at safety cap ({max_nodes} nodes).",
                "offset": pos,
            })
            break

        # Skip 0x00 / 0xFF filler padding between top-level TLVs
        if depth == 0 and buf[pos] in (0x00, 0xFF):
            pos += 1
            continue

        tag_start = pos
        first_byte = buf[pos]
        pos += 1
        tag_class = _TAG_CLASSES[(first_byte >> 6) & 0x03]
        constructed = bool((first_byte >> 5) & 0x01)

        if (first_byte & 0x1F) == 0x1F:
            tag_len = 1
            terminated = False
            while pos < end and tag_len < 4:
                nxt = buf[pos]
                pos += 1
                tag_len += 1
                if not (nxt & 0x80):
                    terminated = True
                    break
            if not terminated:
                if pos >= end:
                    anomalies.append({
                        "severity": "MEDIUM",
                        "code": "TRUNCATED_TAG",
                        "message": f"Truncated multi-byte BER tag at offset 0x{tag_start:X}.",
                        "offset": tag_start,
                    })
                else:
                    anomalies.append({
                        "severity": "MEDIUM",
                        "code": "OVERLONG_TAG",
                        "message": f"Multi-byte BER tag exceeds 4 octets at offset 0x{tag_start:X}.",
                        "offset": tag_start,
                    })
                break

        tag_hex = buf[tag_start:pos].hex().upper()

        if pos >= end:
            anomalies.append({
                "severity": "MEDIUM",
                "code": "TRUNCATED_LENGTH",
                "message": f"Truncated length octet for tag 0x{tag_hex} at offset 0x{tag_start:X}.",
                "offset": tag_start,
            })
            break

        len_byte = buf[pos]
        pos += 1
        indefinite = False

        if len_byte == 0x80:
            indefinite = True
            anomalies.append({
                "severity": "LOW",
                "code": "BER_INDEFINITE_LENGTH",
                "message": f"Indefinite length (0x80) on tag 0x{tag_hex} violates strict DER.",
                "offset": tag_start,
            })
            eoc_pos = buf.find(b"\x00\x00", pos, end)
            if eoc_pos == -1:
                val_start = pos
                val_end = end
                next_pos = end
                anomalies.append({
                    "severity": "MEDIUM",
                    "code": "MISSING_EOC",
                    "message": f"Indefinite-length tag 0x{tag_hex} missing 0x00 0x00 end-of-contents marker.",
                    "offset": tag_start,
                })
            else:
                val_start = pos
                val_end = eoc_pos
                next_pos = eoc_pos + 2
            length = val_end - val_start
        elif len_byte < 0x80:
            length = len_byte
            val_start = pos
            val_end = pos + length
            next_pos = val_end
        else:
            num_octets = len_byte & 0x7F
            if num_octets == 0 or num_octets > 4 or pos + num_octets > end:
                anomalies.append({
                    "severity": "MEDIUM",
                    "code": "INVALID_LENGTH_OCTETS",
                    "message": f"Invalid long-form length ({num_octets} octets) on tag 0x{tag_hex} at offset 0x{tag_start:X}.",
                    "offset": tag_start,
                })
                break
            len_bytes = buf[pos : pos + num_octets]
            length = int.from_bytes(len_bytes, "big")
            if length < 128 or (num_octets > 1 and len_bytes[0] == 0):
                anomalies.append({
                    "severity": "LOW",
                    "code": "NON_MINIMAL_DER_LENGTH",
                    "message": f"Non-minimal DER long-form length ({length}) on tag 0x{tag_hex}.",
                    "offset": tag_start,
                })
            pos += num_octets
            val_start = pos
            val_end = pos + length
            next_pos = val_end

        truncated = False
        if val_end > end:
            truncated = True
            anomalies.append({
                "severity": "MEDIUM",
                "code": "TRUNCATED_VALUE",
                "message": (
                    f"Tag 0x{tag_hex} declares {length} byte(s) at offset 0x{tag_start:X}, "
                    f"but only {end - val_start} remain."
                ),
                "offset": tag_start,
            })
            val_end = end
            next_pos = end

        val = buf[val_start:val_end]
        counter[0] += 1

        node: dict[str, Any] = {
            "tag": tag_hex,
            "name": _SGP22_TAG_NAMES.get(tag_hex, f"TAG_{tag_hex}"),
            "class": tag_class,
            "constructed": constructed,
            "offset": tag_start,
            "length": length,
            "actual_length": len(val),
            "indefinite_length": indefinite,
            "truncated": truncated,
        }

        if constructed:
            if depth >= max_depth:
                anomalies.append({
                    "severity": "MEDIUM",
                    "code": "MAX_TLV_DEPTH",
                    "message": f"Exceeded bounded recursion depth ({max_depth}) at tag 0x{tag_hex}.",
                    "offset": tag_start,
                })
                node["children"] = []
            else:
                node["children"] = _parse_nodes(
                    buf,
                    val_start,
                    val_end,
                    depth=depth + 1,
                    max_depth=max_depth,
                    max_nodes=max_nodes,
                    counter=counter,
                    anomalies=anomalies,
                    redact=redact,
                    parent_tag=tag_hex,
                )
        else:
            if redact and tag_hex in _SENSITIVE_TAGS:
                node["value_hex"] = f"[REDACTED:tag={tag_hex}:bytes={len(val)}:sha256={sha256_hex(val)[:12]}]"
            else:
                node["value_hex"] = val[:64].hex().upper()

            if tag_hex == "5A":
                if parent_tag == "BF3E" or len(val) == 16:
                    node["decoded_eid"] = decode_eid_bcd(val, redact=redact)
                else:
                    node["decoded_iccid"] = decode_iccid_bcd(val, redact=redact)
            elif tag_hex == "4F":
                aid_hex = val.hex().upper()
                node["decoded_aid"] = {"aid": aid_hex, "label": identify_aid(aid_hex)}
            elif tag_hex == "06":
                oid_str, oid_ok = decode_oid(val)
                node["decoded_oid"] = oid_str
                if not oid_ok:
                    anomalies.append({
                        "severity": "MEDIUM",
                        "code": "TRUNCATED_OID",
                        "message": f"Truncated ASN.1 OID encoding at offset 0x{tag_start:X}.",
                        "offset": tag_start,
                    })
            elif tag_hex in ("0C", "13", "16", "5F50", "90", "91", "92"):
                if redact and tag_hex in _SENSITIVE_TAGS:
                    node["decoded_text"] = f"[REDACTED:tag={tag_hex}:bytes={len(val)}]"
                else:
                    node["decoded_text"] = val.decode("utf-8", errors="replace")
            elif tag_hex in ("02", "95", "9F70") and 1 <= len(val) <= 8:
                int_val = int.from_bytes(val, "big", signed=(tag_hex == "02"))
                node["decoded_int"] = int_val
                if tag_hex == "95":
                    node["decoded_profile_class"] = _PROFILE_CLASS_MAP.get(int_val, f"unknown({int_val})")
                elif tag_hex == "9F70":
                    node["decoded_profile_state"] = _PROFILE_STATE_MAP.get(int_val, f"unknown({int_val})")

        nodes.append(node)
        pos = next_pos

    return nodes


def _collect_metadata(nodes: Sequence[dict[str, Any]], meta: dict[str, Any]) -> None:
    for node in nodes:
        tag = node.get("tag", "")
        if tag in ("BF20", "BF21", "BF22", "BF23", "BF25", "BF2D", "BF2E", "BF36", "BF37", "BF38", "BF39", "BF3E", "E3"):
            meta["sgp22_structures"].append(f"{tag}:{node.get('name')}")
        if "decoded_iccid" in node:
            meta["iccids"].append(node["decoded_iccid"])
        if "decoded_eid" in node:
            meta["eids"].append(node["decoded_eid"])
        if "decoded_aid" in node:
            meta["aids"].append(node["decoded_aid"])
        if "decoded_oid" in node:
            meta["oids"].append(node["decoded_oid"])
        if tag == "90" and "decoded_text" in node:
            meta["profile_nickname"] = node["decoded_text"]
        elif tag == "91" and "decoded_text" in node:
            meta["service_provider_name"] = node["decoded_text"]
        elif tag == "92" and "decoded_text" in node:
            meta["profile_name"] = node["decoded_text"]
        elif tag == "95" and "decoded_profile_class" in node:
            meta["profile_class"] = node["decoded_profile_class"]
        elif tag == "9F70" and "decoded_profile_state" in node:
            meta["profile_state"] = node["decoded_profile_state"]
        children = node.get("children")
        if children:
            _collect_metadata(children, meta)


def decode_tlv_bytes(
    data: bytes,
    *,
    redact: bool = False,
    source: str = "<memory>",
    max_depth: int = MAX_TLV_DEPTH,
    max_nodes: int = MAX_TLV_NODES,
) -> dict[str, Any]:
    """Decode ASN.1 BER-TLV bytes under bounded safety caps and emit a SHA-384 report."""
    if len(data) > MAX_INPUT_BYTES:
        raise ValueError(f"TLV payload exceeds bounded size limit ({MAX_INPUT_BYTES} bytes).")
    if max_depth < 1 or max_nodes < 1:
        raise ValueError("max_depth and max_nodes must be >= 1.")

    anomalies: list[dict[str, Any]] = []
    counter = [0]
    nodes = _parse_nodes(
        data,
        0,
        len(data),
        depth=0,
        max_depth=max_depth,
        max_nodes=max_nodes,
        counter=counter,
        anomalies=anomalies,
        redact=redact,
    )

    meta: dict[str, Any] = {
        "sgp22_structures": [],
        "iccids": [],
        "eids": [],
        "aids": [],
        "oids": [],
        "profile_nickname": None,
        "service_provider_name": None,
        "profile_name": None,
        "profile_class": None,
        "profile_state": None,
    }
    _collect_metadata(nodes, meta)
    meta["sgp22_structures"] = sorted(set(meta["sgp22_structures"]))
    meta["oids"] = sorted(set(meta["oids"]))

    findings: list[dict[str, Any]] = [dict(a) for a in anomalies]

    if not data:
        findings.append({
            "severity": "MEDIUM",
            "code": "TLV_EMPTY_INPUT",
            "message": "TLV input is empty (0 bytes).",
        })

    for iccid_info in meta["iccids"]:
        label = iccid_info.get("iccid") if redact else iccid_info.get("iccid_masked", iccid_info.get("iccid"))
        if iccid_info.get("malformed_nibbles") or not iccid_info.get("luhn_valid"):
            findings.append({
                "severity": "MEDIUM",
                "code": "ICCID_LUHN_WARN",
                "message": f"ICCID {label} failed BCD/Luhn check (len={iccid_info.get('length')}).",
            })
        else:
            findings.append({
                "severity": "INFO",
                "code": "ICCID_VALID",
                "message": f"Decoded valid SGP.22 ICCID {label} (Luhn OK).",
            })

    for eid_info in meta["eids"]:
        label = eid_info.get("eid") if redact else eid_info.get("eid_masked", eid_info.get("eid"))
        if not eid_info.get("is_32_digits") or not eid_info.get("iso7064_mod97_valid"):
            findings.append({
                "severity": "MEDIUM",
                "code": "EID_MOD97_WARN",
                "message": f"EID {label} failed 32-digit ISO 7064 Mod 97-10 validation.",
            })
        else:
            findings.append({
                "severity": "INFO",
                "code": "EID_VALID",
                "message": f"Decoded valid 32-digit EID {label} (Mod 97-10 OK).",
            })

    if meta["profile_class"] == "test":
        findings.append({
            "severity": "LOW",
            "code": "TEST_PROFILE_CLASS",
            "message": "Profile declares profileClass=test (0); verify not deployed as operational.",
        })

    if meta["sgp22_structures"]:
        findings.append({
            "severity": "INFO",
            "code": "SGP22_STRUCTURES",
            "message": "Recognized SGP.22 structures: " + ", ".join(meta["sgp22_structures"]),
        })

    entropy = shannon_entropy(data)
    if entropy >= 7.5 and len(data) >= 64:
        findings.append({
            "severity": "INFO",
            "code": "HIGH_ENTROPY_SEGMENT",
            "message": f"High entropy ({entropy} bits/byte) consistent with bound/encrypted profile data.",
        })

    summary = {
        "size_bytes": len(data),
        "tlv_node_count": counter[0],
        "entropy_bits_per_byte": entropy,
        "sgp22_structure_count": len(meta["sgp22_structures"]),
        "iccid_count": len(meta["iccids"]),
        "eid_count": len(meta["eids"]),
    }

    leaves = [
        f"input:{sha256_hex(data)}",
        canonical_json(summary),
        *(canonical_json(f) for f in findings),
    ]
    return build_report(
        kind="tlv",
        source=source,
        input_sha256=sha256_hex(data),
        redacted=redact,
        summary=summary,
        data={"metadata": meta, "tlv_tree": nodes},
        findings=findings,
        merkle_leaves=leaves,
    )


def _decode_hex_string(text: str) -> bytes:
    lines = [line.split("#", 1)[0] for line in text.splitlines()]
    cleaned = _HEX_STRIP_RE.sub("", "".join(lines))
    if not cleaned:
        return b""
    if len(cleaned) % 2 != 0:
        raise ValueError(f"Odd number of hexadecimal digits ({len(cleaned)}).")
    return bytes.fromhex(cleaned)


def inspect_tlv_input(
    hex_or_path: str | Path,
    *,
    redact: bool = False,
    max_depth: int = MAX_TLV_DEPTH,
    max_nodes: int = MAX_TLV_NODES,
) -> dict[str, Any]:
    """Decode BER-TLV from either a hex string or a binary/hex file path."""
    if isinstance(hex_or_path, Path):
        if not hex_or_path.is_file():
            raise FileNotFoundError(f"TLV file not found: {hex_or_path}")
        raw = hex_or_path.read_bytes()
        source = str(hex_or_path)
        suffix = hex_or_path.suffix.lower()
        if suffix in (".hex", ".txt"):
            raw = _decode_hex_string(raw.decode("utf-8", errors="strict"))
        return decode_tlv_bytes(raw, redact=redact, source=source, max_depth=max_depth, max_nodes=max_nodes)

    text_arg = str(hex_or_path)
    candidate = Path(text_arg)
    if "\n" not in text_arg and candidate.is_file():
        raw = candidate.read_bytes()
        suffix = candidate.suffix.lower()
        if suffix in (".hex", ".txt"):
            raw = _decode_hex_string(raw.decode("utf-8", errors="strict"))
        elif b"\x00" not in raw[:512]:
            try:
                decoded_txt = raw.decode("ascii")
                if _PURE_HEX_TEXT_RE.match(decoded_txt):
                    raw = _decode_hex_string(decoded_txt)
            except (UnicodeDecodeError, ValueError):
                pass
        return decode_tlv_bytes(raw, redact=redact, source=str(candidate), max_depth=max_depth, max_nodes=max_nodes)

    raw = _decode_hex_string(text_arg)
    return decode_tlv_bytes(raw, redact=redact, source="<inline-hex>", max_depth=max_depth, max_nodes=max_nodes)
