"""Offline GSMA SGP.22 eSIM activation-code, ASN.1 BER-TLV, and Android euicc linter.

Strictly read-only, zero-dependency Python 3.10+ defensive analysis library.
"""

from __future__ import annotations

from .euicc_log import inspect_euicc_file, parse_euicc_dumpsys
from .lpa import lint_lpa_code, lint_lpa_input
from .receipt import (
    CONSTITUTIONAL_ADVISORY,
    CONTRACT,
    build_report,
    format_json,
    format_markdown,
    format_terminal,
    merkle_root_sha384,
)
from .tlv import decode_tlv_bytes, inspect_tlv_input

__version__ = "0.1.0"

__all__ = [
    "CONSTITUTIONAL_ADVISORY",
    "CONTRACT",
    "__version__",
    "build_report",
    "decode_tlv_bytes",
    "format_json",
    "format_markdown",
    "format_terminal",
    "inspect_euicc_file",
    "inspect_tlv_input",
    "lint_lpa_code",
    "lint_lpa_input",
    "merkle_root_sha384",
    "parse_euicc_dumpsys",
]
