# `esim-sgp22-lint`

**Offline, zero-dependency GSMA SGP.22 eSIM Activation-Code, ASN.1 BER-TLV & Android `euicc` Linter**

`esim-sgp22-lint` is a pure Python 3.10+ standard-library defensive linter for inspecting eSIM provisioning artifacts offline:

1. **GSMA SGP.22 LPA Activation Strings (`lpa`)**: parses and lints `LPA:1$<SM-DP+>$<MatchingID>[$<OID>[$<ConfirmReq>]]` strings and batch files for FQDN validity, IP-literal or plaintext `http://` hazards, malformed ASN.1 OIDs, MatchingID hygiene, confirmation flag compliance, and QR code readiness.
2. **Bounded ASN.1 BER-TLV & SGP.22 Profile Metadata (`tlv`)**: safely decodes single- and multi-byte tags, definite short/long lengths, non-minimal DER lengths, indefinite lengths, swapped-nibble BCD ICCIDs (Luhn validation), 32-digit EIDs (ISO 7064 Mod 97-10 validation), AIDs, OIDs, and common SGP.22 profile metadata tags (`BF21`, `BF22`, `BF36`, `BF3E`, `9F70`, `5A`, `4F`, `90`-`95`) under strict byte, depth, and node caps.
3. **Android `dumpsys euicc` & `dumpsys isub` Offline Triage (`euicc`)**: extracts bound LPA packages, eUICC card/slot/port and MEP status, embedded profile states (`ENABLED`/`DISABLED`, `OPERATIONAL`/`PROVISIONING`/`TESTING`), and active/inactive subscription records with optional `--filter <name>`.
4. **Deterministic SHA-384 Merkle Audit Receipts & PII Redaction**: seals every inspection in a deterministic domain-separated SHA-384 Merkle root + canonical JSON receipt (`--json`, `--format md`, or ANSI/plain terminal) with `--redact` masking for ICCIDs, EIDs, IMSIs, MatchingIDs, and sensitive tags.

> **Strictly Defensive & Read-Only**: Zero network calls, zero `adb` or subprocess execution, zero carrier/eUICC bypasses, and zero third-party dependencies (`external_actions = 0`).

---

## Architecture

```mermaid
flowchart LR
    A["LPA Activation String / File"] --> L["lpa.py (SGP.22 Linter)"]
    B["BER-TLV Hex / .der Binary"] --> T["tlv.py (Bounded ASN.1 Decoder)"]
    C["Android dumpsys euicc / isub"] --> E["euicc_log.py (Offline Triage)"]
    L --> R["receipt.py (SHA-384 Merkle Receipt + Redaction)"]
    T --> R
    E --> R
    R --> O1["Terminal (ANSI / --no-color)"]
    R --> O2["Canonical JSON (--json)"]
    R --> O3["Markdown Report (--format md)"]
```

---

## Quickstart

Requires **Python 3.10+** (zero pip dependencies).

```bash
git clone https://github.com/Nicholas-Michael-Kloster/esim-sgp22-lint.git
cd esim-sgp22-lint
pip install -e .
```

Or run directly without installing via `python3 -m esim_sgp22_lint`.

### 1. Lint a GSMA SGP.22 LPA Activation Code

```bash
esim-sgp22-lint lpa 'LPA:1$smdp.example.invalid$DEMO-MATCH-001$2.23.146.1.1$1' --redact --no-color
esim-sgp22-lint lpa 'LPA:1$http://192.0.2.10$BAD-CODE$9.99' --json
```

### 2. Inspect ASN.1 BER-TLV / SGP.22 Metadata

```bash
# Synthetic StoreMetadataRequest (BF21) with ICCID (5A), profileName (92), profileClass (95)
esim-sgp22-lint tlv 'BF21185A0A980021436587092143F092074578616D706C65950102' --redact --no-color

# Inspect a binary .der file as Markdown
esim-sgp22-lint tlv path/to/synthetic_metadata.der --format md --redact
```

### 3. Triage Offline Android `dumpsys euicc` / `dumpsys isub` Captures

Capture offline on your own device first:

```bash
adb shell dumpsys euicc > euicc_capture.txt
adb shell dumpsys isub >> euicc_capture.txt
```

Then inspect offline with optional carrier filtering and automatic identifier redaction:

```bash
esim-sgp22-lint euicc euicc_capture.txt --filter "Example" --redact --json
```

---

## Verification

Run the pure-stdlib `unittest` suite (strictly synthetic fixtures only):

```bash
python3 -m unittest discover -s tests -v
```

---

## Related Work

Built out of the **ABL∀TION** defensive analysis toolkit and **Operational Metacognition Research** by Nicholas Michael Kloster:

- [Operational-Metacognition-Research (`zoe-mode`)](https://github.com/Nicholas-Michael-Kloster/Operational-Metacognition-Research)
- [Nuclide Research](https://www.nuclide-research.com/)

## License

MIT License. Copyright (c) 2026 Nicholas Michael Kloster. See [LICENSE](LICENSE).
