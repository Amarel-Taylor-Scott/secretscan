"""Offline tests — realistic secrets/PII, all deterministic, no network."""

import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from secretscan import (  # noqa: E402
    has_secrets, looks_random, luhn, redact, restore, scan, scan_diff,
    scan_path, shannon,
)

SAMPLE = (
    "aws_id = AKIAIOSFODNN7EXAMPLE\n"
    "github = ghp_016C7e9bF2dA3cB4eD5fA6bC7dE8fA9bC0dE1\n"
    "openai = sk-proj-aB3dE6gH9jK2mN5pQ8sT1vW4xZ7bC0dF\n"
    "slack = xoxb-2444-44455-aBcDeFgHiJkLmNoP\n"
    "gcp = AIzaSyA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q\n"
    # split across literals + fake body so this fixture matches secretscan's own
    # regex at runtime without being a contiguous secret GitHub push-protection flags
    "stripe = sk_live_" + "0000FAKEexampleKEY000000\n"
    "jwt = eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\n"
    "pk = -----BEGIN RSA PRIVATE KEY-----\n"
    "email = alice@example.com\n"
    "phone = (415) 555-0132\n"
    "ssn = 123-45-6789\n"
    "card = 4242 4242 4242 4242\n"
    'secret = "Z9yX8wV7uT6sR5qP4oN3mL2kJ1h"\n'
)


def test_detects_each_secret_type():
    types = {f.type for f in scan(SAMPLE)}
    for expected in [
        "aws_access_key", "github_token", "openai_key", "slack_token",
        "google_api_key", "stripe_key", "jwt", "private_key",
        "email", "phone_us", "ssn", "credit_card", "generic_secret",
    ]:
        assert expected in types, "missing detector: " + expected


def test_findings_are_masked_and_located():
    findings = scan("my key is AKIAIOSFODNN7EXAMPLE here")
    aws = [f for f in findings if f.type == "aws_access_key"][0]
    assert aws.match == "AKIA…MPLE"          # preview only, not the full key
    assert aws.severity == "high"
    assert aws.line == 1
    assert "AKIAIOSFODNN7EXAMPLE" not in aws.match


def test_generic_entropy_gate():
    hi = scan('config: secret = "8f3Kd9Lm2Qp7Rs5Tv1Wx0Yz"')
    assert any(f.type == "generic_secret" for f in hi)
    # placeholders / dictionary words must NOT trip the generic detector
    assert not any(f.type == "generic_secret" for f in scan('api_key = "example"'))
    assert not any(f.type == "generic_secret" for f in scan('password = "changeme"'))


def test_luhn_gating():
    valid = scan("card: 4242 4242 4242 4242")
    assert any(f.type == "credit_card" for f in valid)
    invalid = scan("number: 1234 5678 9012 3456")  # fails Luhn
    assert not any(f.type == "credit_card" for f in invalid)
    assert luhn("4242424242424242") is True
    assert luhn("1234567890123456") is False


def test_entropy_helpers():
    assert shannon("") == 0.0
    assert shannon("aaaa") == 0.0
    assert abs(shannon("abcd") - 2.0) < 1e-9
    assert looks_random("8f3Kd9Lm2Qp7Rs5Tv1Wx") is True
    assert looks_random("password") is False
    assert looks_random("aaaaaaaa") is False


def test_redact_restore_roundtrip():
    text = ("Hi, my key is AKIAIOSFODNN7EXAMPLE and email bob@corp.com.\n"
            "Card 4242 4242 4242 4242, ssn 123-45-6789. Done.")
    clean, mapping = redact(text)  # placeholder mode
    assert "AKIAIOSFODNN7EXAMPLE" not in clean
    assert "bob@corp.com" not in clean
    assert "[REDACTED_AWS_ACCESS_KEY]" in clean
    assert "[REDACTED_EMAIL]" in clean
    assert restore(clean, mapping) == text


def test_redact_mask_mode_same_length():
    text = "key AKIAIOSFODNN7EXAMPLE end"
    clean, mapping = redact(text, mode="mask")
    assert "AKIAIOSFODNN7EXAMPLE" not in clean
    assert "*" * len("AKIAIOSFODNN7EXAMPLE") in clean
    assert len(clean) == len(text)


def test_plain_prose_no_findings():
    text = ("The quick brown fox jumps over the lazy dog while the team "
            "reviews the quarterly plan and grabs coffee.")
    assert scan(text) == []
    assert has_secrets(text) is False


def test_scan_diff_added_lines_only():
    diff = (
        "--- a/config.py\n"
        "+++ b/config.py\n"
        "@@ -1,2 +1,3 @@\n"
        " context = ok\n"
        "-old = AKIAIOSFODNN7EXAMPLE\n"            # removed -> ignored
        "+new = AKIAB2C3D4E5F6G7H8JK\n"            # added  -> flagged
    )
    findings = scan_diff(diff)
    assert len(findings) == 1
    assert findings[0].type == "aws_access_key"
    assert findings[0].match.endswith("H8JK")      # the added key, not the removed one


def test_scan_path_walks_and_skips_binary_and_vcs():
    here = os.path.dirname(os.path.abspath(__file__))
    with tempfile.TemporaryDirectory(dir=here) as d:
        with open(os.path.join(d, "config.env"), "w") as fh:
            fh.write("AWS_KEY=AKIAIOSFODNN7EXAMPLE\n")
        with open(os.path.join(d, "blob.bin"), "wb") as fh:
            fh.write(b"\x00\x01AKIAIOSFODNN7EXAMPLE\x00")   # binary -> skipped
        os.mkdir(os.path.join(d, ".git"))
        with open(os.path.join(d, ".git", "leaked"), "w") as fh:
            fh.write("AKIAIOSFODNN7EXAMPLE\n")              # .git -> skipped
        results = scan_path(d)
    found = {os.path.basename(p) for p in results}
    assert "config.env" in found
    assert "blob.bin" not in found
    assert "leaked" not in found


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for fn in fns:
        fn()
        print("ok", fn.__name__)
    print("\n%d passed" % len(fns))
