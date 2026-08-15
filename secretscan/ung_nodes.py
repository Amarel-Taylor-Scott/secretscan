"""UNG node adapters for secretscan — pure, JSON-in/JSON-out wrappers.

Each function wraps a documented secretscan API with JSON-serializable inputs
and outputs only (dict/list/str/int/float/bool/None); Finding namedtuples
become dicts. Single-output nodes return the output value directly; the
redact node returns a dict keyed by output name. ``scan_path`` is excluded:
it walks the filesystem, which UNG nodes must not do — feed file contents to
the ``scan`` node instead. No I/O, no network, no filesystem access.
"""

from __future__ import annotations

from .entropy import looks_random as _looks_random, luhn as _luhn, shannon as _shannon
from .files import scan_diff as _scan_diff
from .redact import redact as _redact, restore as _restore
from .scan import has_secrets as _has_secrets, scan as _scan


def scan_text(text: str) -> list:
    """Return every secret/PII finding as {type, severity, match, start, end, line}."""
    return [f._asdict() for f in _scan(text)]


def has_secrets_text(text: str) -> bool:
    """Return True when the text contains any secret or PII finding."""
    return _has_secrets(text)


def redact_text(text: str, mode: str = "placeholder") -> dict:
    """Redact every finding; return {"clean": text, "mapping": [replacements]}."""
    clean, mapping = _redact(text, mode=mode)
    return {"clean": clean, "mapping": mapping}


def restore_text(clean: str, mapping: list) -> str:
    """Reverse a placeholder-mode redaction back to the exact original text."""
    return _restore(clean, mapping)


def scan_diff_text(diff: str) -> list:
    """Scan only the ADDED lines of a unified diff for secrets and PII."""
    return [f._asdict() for f in _scan_diff(diff)]


def shannon_entropy(text: str) -> float:
    """Return the Shannon entropy of the text in bits per character."""
    return _shannon(text)


def looks_random_text(text: str, min_bits: float = 3.0) -> bool:
    """Return True when the text looks random enough to be a credential value."""
    return _looks_random(text, min_bits=min_bits)


def luhn_check(digits: str) -> bool:
    """Return True when the digit string passes the Luhn card checksum."""
    return _luhn(digits)


_TAGS = ["license.mit", "runtime.python", "dependency-free"]


def _node(fn, action, caps, summary, inputs, outputs, parameters=None):
    return {
        "fn": fn,
        "id": "amarel.secretscan." + action,
        "capabilities": caps,
        "summary": summary,
        "inputs": inputs,
        "outputs": outputs,
        "parameters": parameters or [],
        "effects": [],
        "determinism": "deterministic",
        "idempotency": "idempotent",
        "tags": _TAGS,
    }


_TEXT_IN = [{"name": "text", "type_id": "amarel.types.text",
             "description": "The text to inspect."}]

NODES = [
    _node(scan_text, "scan", ["security.detect-secrets"],
          "Scan text for API keys, tokens, private keys, JWTs, and PII; "
          "findings carry masked previews safe to log.",
          _TEXT_IN,
          [{"name": "findings", "type_id": "amarel.types.records",
            "description": "Each finding as {type, severity, match, start, end, line}."}]),
    _node(has_secrets_text, "has-secrets", ["security.gate-secrets"],
          "Gate on secrets: True when the text contains any secret or PII.",
          _TEXT_IN,
          [{"name": "found", "type_id": "amarel.types.flag",
            "description": "Whether anything was detected."}]),
    _node(redact_text, "redact", ["security.redact-secrets"],
          "Replace every secret/PII finding with a reversible [REDACTED_*] "
          "placeholder or a same-length mask.",
          _TEXT_IN,
          [{"name": "clean", "type_id": "amarel.types.text",
            "description": "The redacted text."},
           {"name": "mapping", "type_id": "amarel.types.records",
            "description": "Replacements for exact restoration."}],
          [{"name": "mode", "value_type": "string", "default": "placeholder",
            "required": False, "choices": ["placeholder", "mask"]}]),
    _node(restore_text, "restore", ["security.restore-secrets"],
          "Reverse a placeholder-mode redaction back to the exact original.",
          [{"name": "clean", "type_id": "amarel.types.text",
            "description": "The redacted text."},
           {"name": "mapping", "type_id": "amarel.types.records",
            "description": "The mapping produced by the redact node."}],
          [{"name": "restored", "type_id": "amarel.types.text",
            "description": "The exact original text."}]),
    _node(scan_diff_text, "scan-diff", ["security.detect-secrets"],
          "Scan only the added lines of a unified diff — a pre-commit gate.",
          [{"name": "diff", "type_id": "amarel.types.text",
            "description": "Unified diff text (e.g. git diff --cached)."}],
          [{"name": "findings", "type_id": "amarel.types.records",
            "description": "Findings on added lines only."}]),
    _node(shannon_entropy, "shannon-entropy", ["text.measure-entropy"],
          "Measure Shannon entropy in bits per character (the randomness gate "
          "behind generic-secret detection).",
          _TEXT_IN,
          [{"name": "bits", "type_id": "amarel.types.number",
            "description": "Entropy in bits per character."}]),
    _node(looks_random_text, "looks-random", ["text.measure-entropy"],
          "Judge whether a value looks random enough to be a credential "
          "(entropy >= min_bits and not a dictionary-ish string).",
          _TEXT_IN,
          [{"name": "random", "type_id": "amarel.types.flag",
            "description": "Whether the value looks random."}],
          [{"name": "min_bits", "value_type": "number", "default": 3.0,
            "required": False}]),
    _node(luhn_check, "luhn-check", ["text.validate-checksum"],
          "Validate a digit run with the Luhn checksum (the card-number gate).",
          [{"name": "digits", "type_id": "amarel.types.text",
            "description": "The digit string to check."}],
          [{"name": "valid", "type_id": "amarel.types.flag",
            "description": "Whether the checksum passes."}]),
]
