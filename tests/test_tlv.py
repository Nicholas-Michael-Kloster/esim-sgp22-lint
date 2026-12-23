"""Unit tests for pure-stdlib bounded ASN.1 BER-TLV and SGP.22 decoder."""

from __future__ import annotations

import tempfile
from pathlib import Path
import unittest

from esim_sgp22_lint.tlv import decode_tlv_bytes, inspect_tlv_input, luhn_check


def _tlv(tag_hex: str, value: bytes) -> bytes:
    tag = bytes.fromhex(tag_hex)
    n = len(value)
    if n < 0x80:
        length = bytes([n])
    elif n <= 0xFF:
        length = bytes([0x81, n])
    else:
        length = bytes([0x82, (n >> 8) & 0xFF, n & 0xFF])
    return tag + length + value


def _make_synthetic_iccid_bcd(prefix18: str = "890012345678901234") -> tuple[str, bytes]:
    """Build a synthetic 19-digit Luhn-valid ICCID and its swapped-nibble BCD bytes."""
    for check in range(10):
        cand = prefix18 + str(check)
        if luhn_check(cand):
            padded = cand + "F"
            out = bytearray()
            for i in range(0, len(padded), 2):
                lo = int(padded[i], 16)
                hi = int(padded[i + 1], 16)
                out.append((hi << 4) | lo)
            return cand, bytes(out)
    raise AssertionError("Failed to build synthetic Luhn ICCID")


def _make_synthetic_eid(prefix30: str = "890000000000000000000000000000") -> tuple[str, bytes]:
    """Build a synthetic 32-digit EID satisfying ISO 7064 Mod 97-10 (int(eid) % 97 == 1)."""
    base = int(prefix30 + "00")
    rem = base % 97
    check = (98 - rem) % 97
    eid = f"{prefix30}{check:02d}"
    assert int(eid) % 97 == 1
    return eid, bytes.fromhex(eid)


class TestTlvDecoder(unittest.TestCase):
    def test_synthetic_sgp22_store_metadata_request(self) -> None:
        iccid_str, iccid_bcd = _make_synthetic_iccid_bcd()
        # OID 2.23.146.1 -> 2*40+23 = 103 (0x67), 146 -> 0x81 0x12, 1 -> 0x01
        oid_bytes = bytes([0x67, 0x81, 0x12, 0x01])
        aid_bytes = bytes.fromhex("A0000005591010FFFFFFFF8900000100")

        inner = b"".join([
            _tlv("5A", iccid_bcd),
            _tlv("4F", aid_bytes),
            _tlv("06", oid_bytes),
            _tlv("90", b"SyntheticNick"),
            _tlv("91", b"Example Telecom"),
            _tlv("92", b"Demo Profile"),
            _tlv("95", bytes([0x02])),       # operational
            _tlv("9F70", bytes([0x01])),     # enabled
        ])
        payload = _tlv("BF21", inner)

        report = decode_tlv_bytes(payload)
        meta = report["data"]["metadata"]
        self.assertIn("BF21:StoreMetadataRequest", meta["sgp22_structures"])
        self.assertEqual(meta["profile_nickname"], "SyntheticNick")
        self.assertEqual(meta["service_provider_name"], "Example Telecom")
        self.assertEqual(meta["profile_name"], "Demo Profile")
        self.assertEqual(meta["profile_class"], "operational")
        self.assertEqual(meta["profile_state"], "enabled")
        self.assertEqual(meta["oids"], ["2.23.146.1"])
        self.assertEqual(meta["aids"][0]["label"], "GSMA SGP.22 ISD-R")
        self.assertEqual(meta["iccids"][0]["iccid"], iccid_str)
        self.assertTrue(meta["iccids"][0]["luhn_valid"])

        codes = {f["code"] for f in report["findings"]}
        self.assertIn("ICCID_VALID", codes)
        self.assertIn("SGP22_STRUCTURES", codes)

    def test_synthetic_eid_and_redaction(self) -> None:
        eid_str, eid_bytes = _make_synthetic_eid()
        payload = _tlv("BF3E", _tlv("5A", eid_bytes))

        plain = decode_tlv_bytes(payload, redact=False)
        self.assertEqual(plain["data"]["metadata"]["eids"][0]["eid"], eid_str)
        self.assertTrue(plain["data"]["metadata"]["eids"][0]["iso7064_mod97_valid"])

        redacted = decode_tlv_bytes(payload, redact=True)
        self.assertTrue(redacted["redacted"])
        serialized = str(redacted)
        self.assertNotIn(eid_str, serialized)
        self.assertNotIn(eid_bytes.hex().upper(), serialized)
        self.assertIn("[REDACTED:eid:", redacted["data"]["metadata"]["eids"][0]["eid"])

    def test_definite_long_form_and_non_minimal_der_warning(self) -> None:
        # Valid long-form length (>= 128 bytes)
        long_payload = _tlv("04", b"\x41" * 140)
        res_long = decode_tlv_bytes(long_payload)
        self.assertEqual(res_long["data"]["tlv_tree"][0]["length"], 140)
        self.assertNotIn("NON_MINIMAL_DER_LENGTH", {f["code"] for f in res_long["findings"]})

        # Non-minimal DER length: 0x81 0x02 for 2 bytes
        non_min = bytes([0x04, 0x81, 0x02, 0xAA, 0xBB])
        res_nm = decode_tlv_bytes(non_min)
        self.assertIn("NON_MINIMAL_DER_LENGTH", {f["code"] for f in res_nm["findings"]})

    def test_malformed_and_truncated_input_resilience(self) -> None:
        # Truncated value declaring 100 bytes with only 2 present
        truncated = bytes([0xBF, 0x36, 0x64, 0x01, 0x02])
        res = decode_tlv_bytes(truncated)
        codes = {f["code"] for f in res["findings"]}
        self.assertIn("TRUNCATED_VALUE", codes)

        # Truncated multi-byte tag
        trunc_tag = bytes([0x9F, 0x81])
        res_tag = decode_tlv_bytes(trunc_tag)
        self.assertIn("TRUNCATED_TAG", {f["code"] for f in res_tag["findings"]})

        # Indefinite length without EOC
        indef = bytes([0x30, 0x80, 0x04, 0x02, 0x11, 0x22])
        res_indef = decode_tlv_bytes(indef)
        indef_codes = {f["code"] for f in res_indef["findings"]}
        self.assertIn("BER_INDEFINITE_LENGTH", indef_codes)
        self.assertIn("MISSING_EOC", indef_codes)

    def test_depth_and_node_caps(self) -> None:
        # Deeply nested constructed SEQUENCEs (depth 12) parsed with max_depth=4
        blob = _tlv("04", b"\x01")
        for _ in range(12):
            blob = _tlv("30", blob)
        res = decode_tlv_bytes(blob, max_depth=4)
        self.assertIn("MAX_TLV_DEPTH", {f["code"] for f in res["findings"]})

        # Many sibling nodes capped by max_nodes=3
        siblings = _tlv("04", b"\x01") * 10
        res_cap = decode_tlv_bytes(siblings, max_nodes=3)
        self.assertEqual(res_cap["summary"]["tlv_node_count"], 3)
        self.assertIn("TLV_NODE_LIMIT", {f["code"] for f in res_cap["findings"]})

    def test_file_and_hex_input_determinism(self) -> None:
        raw = _tlv("BF21", _tlv("92", b"AlphaProfile") + _tlv("95", bytes([0x00])))
        r_hex = inspect_tlv_input(raw.hex())
        with tempfile.TemporaryDirectory() as td:
            bin_path = Path(td) / "sample.der"
            bin_path.write_bytes(raw)
            r_bin = inspect_tlv_input(bin_path)

        self.assertEqual(r_hex["receipt_sha384"], r_bin["receipt_sha384"])
        self.assertEqual(r_hex["merkle_root_sha384"], r_bin["merkle_root_sha384"])
        self.assertIn("TEST_PROFILE_CLASS", {f["code"] for f in r_bin["findings"]})


if __name__ == "__main__":
    unittest.main()
