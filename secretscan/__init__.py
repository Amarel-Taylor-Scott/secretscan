"""secretscan — detect and redact secrets + PII before they hit an LLM or a commit.

Stdlib only. A pre-prompt / pre-commit gate: scan text, files, or diffs for API
keys, tokens, private keys, JWTs, and PII (emails, phones, SSNs, cards), then
redact them with reversible placeholders.

    from secretscan import scan, redact, restore, has_secrets

    has_secrets("my key is AKIAIOSFODNN7EXAMPLE")          # True
    clean, mapping = redact("contact bob@corp.com")         # '[REDACTED_EMAIL]'
    restore(clean, mapping)                                 # exact original back
"""

from __future__ import annotations

from .detectors import DETECTORS
from .entropy import looks_random, luhn, shannon
from .files import scan_diff, scan_path
from .redact import redact, restore
from .scan import Finding, has_secrets, scan

__all__ = [
    "scan", "has_secrets", "Finding",
    "redact", "restore",
    "scan_path", "scan_diff",
    "shannon", "looks_random", "luhn",
    "DETECTORS",
]
__version__ = "0.1.0"
