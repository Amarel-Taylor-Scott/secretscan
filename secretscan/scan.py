"""Run the detectors over text and return clean, de-overlapped findings.

The core entry points are :func:`scan` (list of :class:`Finding`) and
:func:`has_secrets` (bool gate). Stored ``match`` previews are masked so the
findings list is itself safe to print or log.
"""

from __future__ import annotations

from typing import List, NamedTuple

from .detectors import DETECTORS, SEVERITY_RANK
from .entropy import looks_random, luhn


class Finding(NamedTuple):
    type: str
    severity: str
    match: str          # masked preview, e.g. "AKIA…NUTX"
    start: int          # offset into the scanned text (inclusive)
    end: int            # offset into the scanned text (exclusive)
    line: int           # 1-based line number


def _mask(s: str) -> str:
    """Short, non-revealing preview of a secret (first/last few chars)."""
    one_line = s.replace("\r", "").replace("\n", " ").strip()
    n = len(one_line)
    if n <= 4:
        return "*" * n
    keep = 4 if n > 12 else 2
    return one_line[:keep] + "…" + one_line[-keep:]


def _overlaps(a, b) -> bool:
    # a, b are (name, severity, raw, start, end)
    return a[3] < b[4] and b[3] < a[4]


def _dedupe(raw_findings):
    """Drop overlapping findings, keeping the higher-severity / longer one."""
    ordered = sorted(
        raw_findings,
        key=lambda f: (SEVERITY_RANK.get(f[1], 0), f[4] - f[3]),
        reverse=True,
    )
    kept = []
    for f in ordered:
        if any(_overlaps(f, k) for k in kept):
            continue
        kept.append(f)
    return kept


def scan(text: str) -> List[Finding]:
    """Scan ``text`` and return de-overlapped, masked :class:`Finding` objects."""
    raw_findings = []
    for name, severity, rx in DETECTORS:
        for m in rx.finditer(text):
            if name == "generic_secret":
                value = m.group(2)
                if not looks_random(value):
                    continue
                start, end, raw = m.start(2), m.end(2), value
            elif name == "credit_card":
                raw = m.group(0)
                if not luhn(raw):
                    continue
                start, end = m.start(), m.end()
            else:
                raw = m.group(0)
                start, end = m.start(), m.end()
            raw_findings.append((name, severity, raw, start, end))

    findings = []
    for name, severity, raw, start, end in _dedupe(raw_findings):
        line = text.count("\n", 0, start) + 1
        findings.append(Finding(name, severity, _mask(raw), start, end, line))
    findings.sort(key=lambda f: (f.start, f.end))
    return findings


def has_secrets(text: str) -> bool:
    """True if ``text`` contains any secret or PII finding (use as a gate)."""
    return bool(scan(text))
