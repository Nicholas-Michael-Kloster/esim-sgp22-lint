"""Unit tests for GSMA SGP.22 LPA activation code parser and linter."""

from __future__ import annotations

import tempfile
from pathlib import Path
import unittest

from esim_sgp22_lint.lpa import lint_lpa_code, lint_lpa_input


class TestLpaLinter(unittest.TestCase):
    def test_valid_full_sgp22_code_with_rfc2606_host(self) -> None:
        code = "LPA:1$smdp.example.invalid$SYNTHETIC-MATCH-001$2.23.146.1.1$1"
        report = lint_lpa_code(code)
        self.assertEqual(report["kind"], "lpa")
        self.assertEqual(report["summary"]["valid_count"], 1)
        self.assertEqual(report["summary"]["invalid_count"], 0)
        self.assertFalse(report["summary"]["has_errors"])

        rec = report["data"]["records"][0]
        self.assertTrue(rec["valid_syntax"])
        fields = rec["fields"]
        self.assertEqual(fields["format_version"], "1")
        self.assertEqual(fields["smdp_address"], "smdp.example.invalid")
        self.assertTrue(fields["smdp_is_fqdn"])
        self.assertEqual(fields["matching_id"], "SYNTHETIC-MATCH-001")
        self.assertEqual(fields["smdp_oid"], "2.23.146.1.1")
        self.assertTrue(fields["oid_valid"])
        self.assertTrue(fields["confirmation_code_required"])
        self.assertTrue(rec["qr_readiness"]["camera_friendly"])

        codes = {f["code"] for f in report["findings"]}
        self.assertIn("LPA_GSMA_RSP_OID", codes)
        self.assertIn("LPA_CONFIRMATION_CODE_REQUIRED", codes)
        self.assertIn("LPA_SYNTHETIC_OR_LOCAL_HOST", codes)

    def test_ip_literal_and_non_tls_scheme_flagged(self) -> None:
        report = lint_lpa_code("LPA:1$http://192.0.2.42:8080$TEST-ID")
        codes = {f["code"] for f in report["findings"]}
        self.assertIn("LPA_NON_TLS_SCHEME", codes)
        self.assertIn("LPA_IP_LITERAL_SMDP", codes)
        self.assertIn("LPA_NON_STANDARD_PORT", codes)
        self.assertTrue(report["summary"]["has_errors"])
        self.assertEqual(report["summary"]["invalid_count"], 1)

    def test_ipv6_literal_flagged(self) -> None:
        report = lint_lpa_code("LPA:1$[2001:db8::1]$TEST-IPV6")
        codes = {f["code"] for f in report["findings"]}
        self.assertIn("LPA_IP_LITERAL_SMDP", codes)
        self.assertEqual(report["data"]["records"][0]["fields"]["smdp_ip_version"], "IPv6")

    def test_malformed_oid_and_confirm_flag(self) -> None:
        report = lint_lpa_code("LPA:1$smdp.example.invalid$MATCH-02$9.01.bad$true")
        codes = {f["code"] for f in report["findings"]}
        self.assertIn("LPA_MALFORMED_OID", codes)
        self.assertIn("LPA_INVALID_CONFIRMATION_FLAG", codes)
        self.assertFalse(report["data"]["records"][0]["fields"]["oid_valid"])

    def test_missing_prefix_and_too_few_fields(self) -> None:
        report = lint_lpa_code("not-an-lpa-string")
        codes = {f["code"] for f in report["findings"]}
        self.assertIn("LPA_MISSING_PREFIX", codes)
        self.assertIn("LPA_TOO_FEW_FIELDS", codes)
        self.assertTrue(report["summary"]["has_errors"])

    def test_matching_id_hygiene_and_redaction(self) -> None:
        synthetic_matching_id = "SYNTHETIC-TEST-MATCHING-999"
        report = lint_lpa_code(f"LPA:1$smdp.example.invalid${synthetic_matching_id}", redact=True)
        self.assertTrue(report["redacted"])
        serialized = str(report)
        self.assertNotIn(synthetic_matching_id, serialized)
        self.assertIn("[REDACTED:matching_id:", report["data"]["records"][0]["fields"]["matching_id"])

        unsafe = lint_lpa_code("LPA:1$smdp.example.invalid$BAD;INJECT <script>")
        codes = {f["code"] for f in unsafe["findings"]}
        self.assertIn("LPA_MATCHING_ID_WHITESPACE", codes)
        self.assertIn("LPA_MATCHING_ID_UNSAFE_CHARS", codes)

    def test_batch_file_and_sha384_determinism(self) -> None:
        content = (
            "# Synthetic batch test file\n"
            "LPA:1$smdp.example.invalid$BATCH-001\n"
            "\n"
            "LPA:1$https://smdp.example.invalid/path$BATCH-002\n"
        )
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "codes.txt"
            p.write_text(content, encoding="utf-8")
            r1 = lint_lpa_input(p, redact=True)
            r2 = lint_lpa_input(p, redact=True)

        self.assertEqual(r1["summary"]["records_inspected"], 2)
        self.assertEqual(r1["summary"]["valid_count"], 1)
        self.assertEqual(r1["summary"]["invalid_count"], 1)
        self.assertEqual(r1["receipt_sha384"], r2["receipt_sha384"])
        self.assertEqual(r1["merkle_root_sha384"], r2["merkle_root_sha384"])
        self.assertEqual(len(r1["receipt_sha384"]), 96)
        self.assertEqual(len(r1["merkle_root_sha384"]), 96)
        self.assertNotIn("BATCH-001", str(r1))


if __name__ == "__main__":
    unittest.main()
