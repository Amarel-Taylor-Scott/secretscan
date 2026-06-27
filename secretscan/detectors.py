"""The detector table — what a secret/PII pattern looks like.

Each entry is ``(name, severity, compiled_regex)``. Two detectors are noisy by
nature and are *gated* downstream in :mod:`secretscan.scan` rather than here:

* ``generic_secret`` — ``key = value`` assignments; only kept if the captured
  value (group 2) passes :func:`secretscan.entropy.looks_random`.
* ``credit_card`` — digit runs; only kept if they pass a Luhn check.

Severity drives de-overlap (a more specific, higher-severity hit wins over a
generic one covering the same span). Stdlib only (``re``).
"""

from __future__ import annotations

import re

# name, severity, compiled pattern
DETECTORS = [
    ("private_key", "critical", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("aws_access_key", "high", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("github_token", "high", re.compile(r"gh[poasru]_[A-Za-z0-9]{30,}")),
    ("openai_key", "high", re.compile(r"sk-(?:proj-)?[A-Za-z0-9_-]{20,}")),
    ("slack_token", "high", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("google_api_key", "high", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("stripe_key", "high", re.compile(r"(?:sk|pk)_(?:live|test)_[0-9A-Za-z]{16,}")),
    ("jwt", "medium", re.compile(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")),
    # group(1) = keyword, group(2) = value (entropy-gated in scan.py)
    ("generic_secret", "medium", re.compile(
        r"""(?i)(api[_-]?key|secret|token|passwd|password)\s*[:=]\s*['"]?([A-Za-z0-9+/_\-]{8,})""")),
    # --- PII ---
    ("ssn", "high", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("credit_card", "high", re.compile(r"\b(?:\d[ -]?){13,16}\b")),  # Luhn-gated in scan.py
    ("email", "low", re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")),
    ("phone_us", "low", re.compile(
        r"(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}")),
]

# Higher = more severe; used to pick a winner when two findings overlap.
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
