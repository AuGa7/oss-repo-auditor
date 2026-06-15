"""Command line entry point for oss-repo-auditor."""

import argparse
import json
import sys
from pathlib import Path

from .auditor import AuditOptions, audit_repository


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="oss-repo-auditor",
        description="Audit a local repository before open-sourcing it.",
    )
    parser.add_argument(
        "root",
        nargs="?",
        default=".",
        help="Repository path to audit. Defaults to the current directory.",
    )
    parser.add_argument(
        "--out",
        help="Write the report to this file instead of stdout.",
    )
    parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Report format. Defaults to markdown.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 1 when fail-level findings exist.",
    )
    parser.add_argument(
        "--max-file-mb",
        type=float,
        default=5.0,
        help="Flag files larger than this size. Defaults to 5 MB.",
    )
    parser.add_argument(
        "--extra-term",
        action="append",
        default=[],
        help="Additional case-insensitive term to flag when found.",
    )
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    root = Path(args.root).expanduser().resolve()

    options = AuditOptions(
        max_file_bytes=int(args.max_file_mb * 1024 * 1024),
        extra_terms=tuple(args.extra_term),
    )
    report = audit_repository(root, options)

    if args.format == "json":
        rendered = json.dumps(report.to_dict(), ensure_ascii=False, indent=2)
    else:
        rendered = report.to_markdown()

    if args.out:
        out_path = Path(args.out).expanduser()
        out_path.write_text(rendered + "\n", encoding="utf-8")
        destination = str(out_path)
    else:
        print(rendered)
        destination = "stdout"

    counts = report.counts_by_severity()
    print(
        "oss-repo-auditor checked {files} files\n"
        "score: {score}/100\n"
        "pass: {pass_count}  warn: {warn_count}  fail: {fail_count}  info: {info_count}\n"
        "report: {destination}".format(
            files=report.files_checked,
            score=report.score,
            pass_count=counts.get("pass", 0),
            warn_count=counts.get("warn", 0),
            fail_count=counts.get("fail", 0),
            info_count=counts.get("info", 0),
            destination=destination,
        ),
        file=sys.stderr if args.out else sys.stdout,
    )

    if args.strict and report.has_failures:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
