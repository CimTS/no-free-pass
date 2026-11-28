# SPDX-License-Identifier: Apache-2.0
"""Command line for the admission check."""

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

from .gate import Request, check
from .scanners import Scanner


def options():
    parser = argparse.ArgumentParser(prog="no-free-pass")
    check_cmd = parser.add_subparsers(dest="action", required=True).add_parser("check")
    check_cmd.add_argument("--repo", type=Path, required=True)
    check_cmd.add_argument("--base", required=True)
    check_cmd.add_argument("--fix", required=True)
    check_cmd.add_argument("--test", required=True, help="command including its arguments")
    check_cmd.add_argument("--test-file", action="append", default=[], help="additional test input")
    check_cmd.add_argument(
        "--restore", action="append", default=[], help="path in a grouped revert"
    )
    check_cmd.add_argument("--timeout", type=int, default=120, metavar="SECONDS")
    check_cmd.add_argument("--known-failures", type=Path, help="external list of case IDs")
    check_cmd.add_argument("--gitleaks", action="store_true")
    check_cmd.add_argument("--pii-guard", metavar="PROGRAM")
    check_cmd.add_argument("--name-pattern", type=Path, metavar="FILE")
    check_cmd.add_argument("--scanner", action="append", default=[], metavar="PROGRAM")
    check_cmd.add_argument("--receipt", type=Path)
    return parser


def policies(args):
    specs = []
    if args.gitleaks:
        specs.append(Scanner("gitleaks", "gitleaks"))
    if args.pii_guard:
        specs.append(Scanner("pii-guard", args.pii_guard))
    if args.name_pattern:
        specs.append(Scanner("name-pattern", "rg", args.name_pattern.resolve()))
    specs.extend(Scanner(f"external-{i}", exe) for i, exe in enumerate(args.scanner, start=1))
    return specs


def save(path, content):
    with tempfile.NamedTemporaryFile(
        dir=path.parent, mode="w", encoding="utf-8", delete=False
    ) as fp:
        temporary = Path(fp.name)
        try:
            fp.write(content)
            fp.close()
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def main(argv=None):
    args = options().parse_args(argv)
    request = Request(
        repo=args.repo.resolve(),
        base=args.base,
        fix=args.fix,
        command=args.test,
        test_files=tuple(args.test_file),
        restore=tuple(args.restore),
        timeout=args.timeout,
        known_file=args.known_failures,
        scanners=policies(args),
    )
    receipt = check(request)
    content = json.dumps(receipt, ensure_ascii=True, indent=2) + "\n"
    if args.receipt:
        try:
            save(args.receipt, content)
        except OSError:
            receipt.update(verdict="refused", reason="could not save receipt")
            print(json.dumps(receipt))
            return 2
    sys.stdout.write(content)
    return int(receipt["verdict"] != "accepted")
