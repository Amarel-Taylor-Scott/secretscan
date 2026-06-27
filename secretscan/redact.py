"""Redact findings out of text and (for placeholder mode) restore them exactly.

``redact(text)`` swaps each secret for ``[REDACTED_<TYPE>]`` (or same-length
asterisks in ``mode="mask"``) and returns ``(clean, mapping)``. ``restore`` walks
the mapping in document order, so placeholder round-trips are byte-exact even
when several secrets share a type.
"""

from __future__ import annotations

from typing import List, Tuple

from .scan import scan


def redact(text: str, *, mode: str = "placeholder") -> Tuple[str, List[dict]]:
    """Return ``(clean, mapping)`` with every finding replaced.

    ``mode="placeholder"`` -> ``[REDACTED_<TYPE>]`` (reversible via :func:`restore`).
    ``mode="mask"`` -> a run of ``*`` the same length as the secret.
    """
    if mode not in ("placeholder", "mask"):
        raise ValueError("unknown mode: %r" % (mode,))

    findings = scan(text)
    mapping: List[dict] = []
    clean = text
    # Edit right-to-left so earlier offsets stay valid as we splice.
    for f in sorted(findings, key=lambda f: f.start, reverse=True):
        original = text[f.start:f.end]
        if mode == "placeholder":
            token = "[REDACTED_%s]" % f.type.upper()
        else:
            token = "*" * (f.end - f.start)
        clean = clean[:f.start] + token + clean[f.end:]
        mapping.append({
            "type": f.type,
            "start": f.start,
            "end": f.end,
            "original": original,
            "token": token,
        })
    mapping.reverse()  # back to document order
    return clean, mapping


def restore(clean: str, mapping: List[dict]) -> str:
    """Inverse of :func:`redact` for placeholder mode — rebuild the original text."""
    out = []
    pos = 0
    for entry in mapping:
        token = entry["token"]
        idx = clean.find(token, pos)
        if idx == -1:
            continue
        out.append(clean[pos:idx])
        out.append(entry["original"])
        pos = idx + len(token)
    out.append(clean[pos:])
    return "".join(out)
