"""Scan files, directory trees, and unified diffs.

``scan_path`` walks a tree, skipping binary files (NUL sniff), oversized files,
and noise dirs like ``.git``/``node_modules``. ``scan_diff`` looks at *added*
lines only, so a pre-commit hook flags what you're introducing, not what was
already there. Stdlib only (``os``).
"""

from __future__ import annotations

import os
from typing import Dict, Iterator, List, Tuple

from .scan import Finding, scan

MAX_BYTES = 1_000_000  # skip files larger than ~1 MB
SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "__pycache__",
    ".venv", "venv", "dist", "build", ".mypy_cache", ".pytest_cache",
}


def _is_binary(data: bytes) -> bool:
    return b"\x00" in data


def iter_text_files(path: str) -> Iterator[Tuple[str, str]]:
    """Yield ``(filepath, text)`` for each scannable text file at/under ``path``."""
    if os.path.isfile(path):
        candidates = [path]
    else:
        candidates = []
        for root, dirs, names in os.walk(path):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for name in names:
                candidates.append(os.path.join(root, name))

    for fp in candidates:
        try:
            if os.path.getsize(fp) > MAX_BYTES:
                continue
            with open(fp, "rb") as fh:
                raw = fh.read()
        except OSError:
            continue
        if _is_binary(raw):
            continue
        yield fp, raw.decode("utf-8", errors="replace")


def scan_path(path: str) -> Dict[str, List[Finding]]:
    """Scan a file or directory tree; return ``{filepath: findings}`` (non-empty only)."""
    results: Dict[str, List[Finding]] = {}
    for fp, text in iter_text_files(path):
        findings = scan(text)
        if findings:
            results[fp] = findings
    return results


def scan_diff(diff_text: str) -> List[Finding]:
    """Scan only the ADDED lines of a unified diff (``+`` but not ``+++``).

    The reported ``line`` is the 1-based position within the diff; ``start``/``end``
    are offsets within that added line's content.
    """
    findings: List[Finding] = []
    for i, line in enumerate(diff_text.splitlines(), start=1):
        if line.startswith("+") and not line.startswith("+++"):
            for f in scan(line[1:]):
                findings.append(f._replace(line=i))
    return findings
