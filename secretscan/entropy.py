"""Entropy + checksum helpers used to gate noisy detectors.

Stdlib only (``math``). ``shannon`` measures bits-of-information per character;
``looks_random`` is the heuristic that tells a real secret from a placeholder
like ``changeme``; ``luhn`` validates credit-card candidates.
"""

from __future__ import annotations

import math


def shannon(s: str) -> float:
    """Shannon entropy of ``s`` in bits per character (0.0 for empty/uniform)."""
    if not s:
        return 0.0
    n = len(s)
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def looks_random(s: str, min_bits: float = 3.0) -> bool:
    """True if ``s`` is long and high-entropy enough to look like a real secret.

    Dictionary words and obvious placeholders (``example``, ``changeme``,
    ``password``) fall below ``min_bits`` and are rejected, which keeps the
    entropy-gated generic detector from firing on every ``key = value`` line.
    """
    if len(s) < 8:
        return False
    return shannon(s) >= min_bits


def luhn(digits: str) -> bool:
    """Validate a string of digits (separators ignored) with the Luhn checksum.

    Used to keep the credit-card detector from flagging arbitrary 13-16 digit
    runs. Requires at least 13 digits.
    """
    ds = [int(c) for c in digits if c.isdigit()]
    if len(ds) < 13:
        return False
    total = 0
    for i, d in enumerate(reversed(ds)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0
