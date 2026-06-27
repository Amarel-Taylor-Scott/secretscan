"""The ``secretscan`` command — a pre-prompt / pre-commit gate.

    secretscan path/ ...        # scan files/dirs, print findings
    cat prompt.txt | secretscan # scan stdin
    ... | secretscan --redact   # print cleaned text instead of findings
    git diff | secretscan --diff# scan only added lines

Exit status is 1 when anything is found (so it works as a gate), else 0.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional

from .files import iter_text_files, scan_diff, scan_path
from .redact import redact
from .scan import Finding, scan


def _finding_dict(f: Finding) -> dict:
    return {
        "type": f.type,
        "severity": f.severity,
        "match": f.match,
        "start": f.start,
        "end": f.end,
        "line": f.line,
    }


def _fmt(f: Finding) -> str:
    return "%-8s  %-16s  line %-4d  %s" % (f.severity, f.type, f.line, f.match)


def _do_redact(args, mode: str) -> int:
    found = False
    if args.paths:
        multi = len(args.paths) > 1 or any(os.path.isdir(p) for p in args.paths)
        for p in args.paths:
            for fp, text in iter_text_files(p):
                clean, mapping = redact(text, mode=mode)
                found = found or bool(mapping)
                if multi:
                    sys.stdout.write("# %s\n" % fp)
                sys.stdout.write(clean)
                if clean and not clean.endswith("\n"):
                    sys.stdout.write("\n")
    else:
        clean, mapping = redact(sys.stdin.read(), mode=mode)
        found = bool(mapping)
        sys.stdout.write(clean)
        if clean and not clean.endswith("\n"):
            sys.stdout.write("\n")
    return 1 if found else 0


def _do_scan(args) -> int:
    if args.paths:
        results = {}
        for p in args.paths:
            results.update(scan_path(p))
        if args.as_json:
            print(json.dumps(
                {fp: [_finding_dict(f) for f in fs] for fp, fs in results.items()},
                indent=2))
        else:
            for fp in sorted(results):
                for f in results[fp]:
                    print("%s: %s" % (fp, _fmt(f)))
        return 1 if results else 0

    text = sys.stdin.read()
    findings: List[Finding] = scan_diff(text) if args.diff else scan(text)
    if args.as_json:
        print(json.dumps([_finding_dict(f) for f in findings], indent=2))
    else:
        for f in findings:
            print(_fmt(f))
    return 1 if findings else 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="secretscan",
        description="Detect and redact secrets + PII before they reach an LLM or a commit.")
    parser.add_argument("paths", nargs="*",
                        help="files or directories to scan (default: read stdin)")
    parser.add_argument("--redact", action="store_true",
                        help="print redacted text instead of findings")
    parser.add_argument("--mask", action="store_true",
                        help="with --redact, replace with asterisks instead of [REDACTED_*]")
    parser.add_argument("--json", action="store_true", dest="as_json",
                        help="emit findings as JSON")
    parser.add_argument("--diff", action="store_true",
                        help="treat stdin as a unified diff; scan added lines only")
    args = parser.parse_args(argv)

    if args.redact:
        return _do_redact(args, "mask" if args.mask else "placeholder")
    return _do_scan(args)
