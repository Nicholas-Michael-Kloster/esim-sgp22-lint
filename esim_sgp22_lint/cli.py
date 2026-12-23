"""Command-line interface for esim-sgp22-lint."""

from __future__ import annotations

import argparse
import sys
from typing import Sequence

from . import __version__
from .euicc_log import inspect_euicc_file
from .lpa import lint_lpa_input
from .receipt import format_json, format_markdown, format_terminal
from .tlv import MAX_TLV_DEPTH, MAX_TLV_NODES, inspect_tlv_input


def _add_common_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit deterministic JSON output (shorthand for --format json).",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "md"),
        default="text",
        help="Output format: text (default), json, or md (Markdown).",
    )
    parser.add_argument(
        "--redact",
        action="store_true",
        help="Redact sensitive identifiers (ICCID, EID, IMSI, MatchingID, profile names).",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color sequences in terminal output.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with status 1 if any ERROR or HIGH finding is reported.",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="esim-sgp22-lint",
        description=(
            "Offline, zero-dependency GSMA SGP.22 eSIM activation-code, ASN.1 BER-TLV, "
            "and Android dumpsys euicc/isub defensive linter."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    p_lpa = sub.add_parser(
        "lpa",
        help="Lint a GSMA SGP.22 LPA activation code string or newline-delimited file.",
    )
    p_lpa.add_argument("code_or_file", help="Activation code (LPA:1$...) or path to text file.")
    _add_common_flags(p_lpa)

    p_tlv = sub.add_parser(
        "tlv",
        help="Decode and lint ASN.1 BER-TLV / SGP.22 hex string or binary file.",
    )
    p_tlv.add_argument("hex_or_bin_file", help="Hexadecimal TLV string or path to .der/.bin/.hex file.")
    p_tlv.add_argument("--max-depth", type=int, default=MAX_TLV_DEPTH, help=f"Maximum TLV recursion depth (default {MAX_TLV_DEPTH}).")
    p_tlv.add_argument("--max-nodes", type=int, default=MAX_TLV_NODES, help=f"Maximum TLV nodes to decode (default {MAX_TLV_NODES}).")
    _add_common_flags(p_tlv)

    p_euicc = sub.add_parser(
        "euicc",
        help="Triage an offline Android `dumpsys euicc` / `dumpsys isub` text capture.",
    )
    p_euicc.add_argument("dumpsys_file", help="Path to saved dumpsys euicc/isub text file.")
    p_euicc.add_argument("--filter", dest="name_filter", default=None, help="Case-insensitive carrier/profile name filter.")
    _add_common_flags(p_euicc)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "lpa":
            report = lint_lpa_input(args.code_or_file, redact=args.redact)
        elif args.command == "tlv":
            report = inspect_tlv_input(
                args.hex_or_bin_file,
                redact=args.redact,
                max_depth=args.max_depth,
                max_nodes=args.max_nodes,
            )
        elif args.command == "euicc":
            report = inspect_euicc_file(
                args.dumpsys_file,
                name_filter=args.name_filter,
                redact=args.redact,
            )
        else:
            parser.error(f"Unknown command: {args.command}")
            return 2
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"esim-sgp22-lint error: {exc}", file=sys.stderr)
        return 2

    out_fmt = "json" if args.json else args.format
    if out_fmt == "json":
        rendered = format_json(report)
    elif out_fmt == "md":
        rendered = format_markdown(report)
    else:
        use_color = (not args.no_color) and sys.stdout.isatty()
        rendered = format_terminal(report, color=use_color)

    print(rendered)

    if args.strict and report.get("summary", {}).get("has_errors"):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
