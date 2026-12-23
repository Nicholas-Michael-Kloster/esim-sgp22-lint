"""Unit tests for Android dumpsys euicc/isub parser, receipts, and CLI."""

from __future__ import annotations

import io
import json
import tempfile
from contextlib import redirect_stdout
from pathlib import Path
import unittest

from esim_sgp22_lint.cli import main as cli_main
from esim_sgp22_lint.euicc_log import parse_euicc_dumpsys
from esim_sgp22_lint.receipt import merkle_root_sha384

SYNTHETIC_DUMPSYS = """\
DUMP OF SERVICE euicc:
EuiccConnector:
  mActiveLpa=ComponentInfo{com.example.lpa/com.example.lpa.EuiccServiceImpl}
  isMultipleEnabledProfilesSupported=true
EuiccCardController:
  UiccCardInfo (cardId=89000000000000000000000000000041, slotIndex=1, portIndex=0, isEuicc=true, isRemovable=false, cardState=CARDSTATE_PRESENT, isMultipleEnabledProfilesSupported=true)
  EuiccProfileInfo (iccid=8900123456789012341, nickname=WorkLine, serviceProviderName=Example Telecom, profileName=Example 5G, state=ENABLED, profileClass=OPERATIONAL, accessRules=[])
  EuiccProfileInfo (iccid=8900987654321098762, nickname=TravelSIM, serviceProviderName=TestNet MVNO, profileName=TestNet Roam, state=DISABLED, profileClass=TESTING)

DUMP OF SERVICE isub:
Active sub info list:
  {id=1, iccId=8900123456789012341, simSlotIndex=1, portIndex=0, displayName=Example 5G, carrierName=Example Telecom, isEmbedded=true, cardId=89000000000000000000000000000041, mcc=001, mnc=01, number=+15550100100}
All sub info list:
  {id=1, iccId=8900123456789012341, simSlotIndex=1, portIndex=0, displayName=Example 5G, carrierName=Example Telecom, isEmbedded=true, cardId=89000000000000000000000000000041}
  {id=2, iccId=8900987654321098762, simSlotIndex=-1, portIndex=-1, displayName=TestNet Roam, carrierName=TestNet MVNO, isEmbedded=true, cardId=89000000000000000000000000000041}
"""


class TestEuiccAndCli(unittest.TestCase):
    def test_euicc_dumpsys_extraction(self) -> None:
        report = parse_euicc_dumpsys(SYNTHETIC_DUMPSYS)
        self.assertEqual(report["kind"], "euicc")
        summary = report["summary"]
        self.assertEqual(summary["lpa_package_count"], 1)
        self.assertEqual(summary["card_count"], 1)
        self.assertTrue(summary["mep_supported"])
        self.assertEqual(summary["profile_count"], 2)
        self.assertEqual(summary["enabled_profile_count"], 1)
        self.assertEqual(summary["disabled_profile_count"], 1)
        self.assertEqual(summary["subscription_count"], 3)
        self.assertEqual(summary["active_subscription_count"], 2)
        self.assertEqual(summary["inactive_subscription_count"], 1)

        data = report["data"]
        self.assertIn("com.example.lpa/com.example.lpa.EuiccServiceImpl", data["lpa_packages"])
        codes = {f["code"] for f in report["findings"]}
        self.assertIn("EUICC_LPA_BOUND", codes)
        self.assertIn("EUICC_MEP_SUPPORTED", codes)
        self.assertIn("EUICC_TEST_PROFILE_PRESENT", codes)
        self.assertIn("EUICC_UNREDACTED_IDENTIFIERS", codes)

    def test_euicc_filter_and_redaction(self) -> None:
        report = parse_euicc_dumpsys(SYNTHETIC_DUMPSYS, name_filter="TestNet", redact=True)
        self.assertTrue(report["redacted"])
        self.assertEqual(report["summary"]["profile_count"], 1)
        self.assertEqual(report["summary"]["subscription_count"], 1)
        self.assertEqual(report["data"]["profiles"][0]["service_provider_name"], "TestNet MVNO")

        serialized = json.dumps(report)
        self.assertNotIn("8900123456789012341", serialized)
        self.assertNotIn("8900987654321098762", serialized)
        self.assertNotIn("89000000000000000000000000000041", serialized)
        self.assertNotIn("+15550100100", serialized)
        self.assertNotIn("EUICC_UNREDACTED_IDENTIFIERS", {f["code"] for f in report["findings"]})

    def test_merkle_root_determinism(self) -> None:
        leaves = ["leaf-a", "leaf-b", "leaf-c"]
        r1 = merkle_root_sha384(leaves)
        r2 = merkle_root_sha384(leaves)
        r3 = merkle_root_sha384(["leaf-a", "leaf-b", "leaf-d"])
        self.assertEqual(r1, r2)
        self.assertNotEqual(r1, r3)
        self.assertEqual(len(r1), 96)

    def test_cli_subcommands(self) -> None:
        # 1. lpa --json --redact
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["lpa", "LPA:1$smdp.example.invalid$CLI-MATCH-123", "--json", "--redact"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["kind"], "lpa")
        self.assertNotIn("CLI-MATCH-123", buf.getvalue())

        # 2. lpa --strict fails on invalid code
        buf_strict = io.StringIO()
        with redirect_stdout(buf_strict):
            rc_strict = cli_main(["lpa", "LPA:1$http://192.0.2.1$BAD", "--strict", "--no-color"])
        self.assertEqual(rc_strict, 1)
        self.assertNotIn("\033[", buf_strict.getvalue())

        # 3. tlv --format md
        buf_tlv = io.StringIO()
        with redirect_stdout(buf_tlv):
            rc_tlv = cli_main(["tlv", "BF2106920444656D6F", "--format", "md"])
        self.assertEqual(rc_tlv, 0)
        self.assertIn("# esim-sgp22-lint Report (`tlv`)", buf_tlv.getvalue())

        # 4. euicc file --filter --redact --json
        with tempfile.TemporaryDirectory() as td:
            dump_path = Path(td) / "dumpsys.txt"
            dump_path.write_text(SYNTHETIC_DUMPSYS, encoding="utf-8")
            buf_euicc = io.StringIO()
            with redirect_stdout(buf_euicc):
                rc_euicc = cli_main(["euicc", str(dump_path), "--filter", "Example", "--redact", "--json"])
            self.assertEqual(rc_euicc, 0)
            euicc_doc = json.loads(buf_euicc.getvalue())
            self.assertEqual(euicc_doc["summary"]["profile_count"], 1)
            self.assertEqual(euicc_doc["summary"]["enabled_profile_count"], 1)
            self.assertEqual(euicc_doc["constitutional"]["external_actions"], 0)


if __name__ == "__main__":
    unittest.main()
