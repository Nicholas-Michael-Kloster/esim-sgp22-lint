# Security Policy

## Scope & Defensive Design

`esim-sgp22-lint` is a strictly **read-only, offline, defensive linter** for GSMA SGP.22 eSIM activation codes, ASN.1 BER-TLV profile metadata, and Android `dumpsys euicc` / `dumpsys isub` diagnostic captures.

- **Zero network access**: never contacts SM-DP+, SM-DS, carrier servers, or external endpoints.
- **Zero shell/ADB execution**: never invokes `adb`, eUICC hardware APIs, or subprocesses; it parses user-supplied strings and files offline.
- **Zero bypass or exploit tooling**: does not generate, alter, sign, or bypass eSIM profiles, carrier locks, or eUICC security domains.
- **Bounded parsing**: enforces explicit byte, TLV node count, and recursion depth limits to protect against malformed or adversarial ASN.1 inputs.
- **Built-in PII redaction**: pass `--redact` to mask ICCIDs, EIDs, IMSIs, MatchingIDs, and sensitive raw tag values before sharing reports.

## Reporting a Vulnerability

If you discover a parser crash, denial-of-service vector (such as unbounded recursion or memory growth on malformed TLV inputs), or redaction bypass:

1. Do **not** include real subscriber ICCIDs, EIDs, IMSIs, or live carrier activation codes in your report.
2. Provide a minimal synthetic reproduction (using RFC 2606 domains such as `smdp.example.invalid` and synthetic hex/log fixtures).
3. Contact the maintainer at `ablation@nuclide-research.com` or open a private security advisory on GitHub.
