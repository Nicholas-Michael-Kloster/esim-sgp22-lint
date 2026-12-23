# Contributing to `esim-sgp22-lint`

Thank you for your interest in contributing to `esim-sgp22-lint`.

## Design Principles

1. **Pure Python 3.10+ Standard Library Only**: Zero third-party runtime or test dependencies.
2. **Strictly Offline & Defensive**: No network I/O, no subprocess execution, and no eUICC/carrier bypass functionality.
3. **Synthetic Test Fixtures Only**: Never commit real ICCIDs, EIDs, IMSIs, carrier matching IDs, or private Android dumps. Always use RFC 2606 reserved domains (`smdp.example.invalid`, `example.test`) and clearly synthetic identifiers.
4. **Deterministic Audit Receipts**: Every linter output must produce identical SHA-384 Merkle receipts for identical inputs.

## Local Development & Testing

```bash
python3 -m unittest discover -s tests -v
```

CLI smoke verification:

```bash
python3 -m esim_sgp22_lint lpa "LPA:1\$smdp.example.invalid\$MATCHING-ID-001" --json
```

## Pull Request Checklist

- [ ] All unit tests pass under Python 3.10+ (`python3 -m unittest discover -s tests -v`).
- [ ] No new external dependencies introduced.
- [ ] New parsing paths handle malformed, truncated, and oversized inputs without unhandled exceptions.
- [ ] `--redact` coverage verified for any newly extracted subscriber or device identifiers.
