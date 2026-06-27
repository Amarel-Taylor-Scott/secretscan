# secretscan

> Catch secrets and PII **before** they leak — into an LLM prompt or a commit.
> AWS/GitHub/OpenAI/Slack/Stripe/Google keys, private-key blocks, JWTs,
> high-entropy `token = …` assignments, plus emails, phones, SSNs, and
> Luhn-valid cards. **Stdlib only**, deterministic, no network, no API keys.

```python
from secretscan import scan, redact, restore, has_secrets

has_secrets("ship it: AKIAIOSFODNN7EXAMPLE")          # True

clean, mapping = redact("email bob@corp.com, key AKIAIOSFODNN7EXAMPLE")
clean        # 'email [REDACTED_EMAIL], key [REDACTED_AWS_ACCESS_KEY]'
restore(clean, mapping)   # exact original back
```

```bash
cat prompt.txt | secretscan --redact | some-llm-call   # scrub before sending
git diff --cached | secretscan --diff                  # pre-commit gate (exit 1 = block)
secretscan src/                                         # walk a tree
```

## The problem

You're about to paste a stack trace, a config file, or a diff into a chat box —
or commit it. Half the time there's a live key or a customer's email buried in
it. `secretscan` is a tiny, dependency-free gate you can drop in front of either
moment. It **exits 1 when it finds anything**, so it slots straight into a hook
or a pipe.

## What it detects

| | type | gating |
|---|---|---|
| 🔴 | private key block | — |
| 🟠 | AWS access key id, GitHub / OpenAI / Slack / Stripe / Google keys | — |
| 🟡 | JWT | — |
| 🟡 | generic `api_key`/`secret`/`token`/`password = …` | **entropy** (skips `changeme`) |
| 🟠 | SSN, credit card | card is **Luhn**-checked |
| 🟢 | email, US phone | — |

The two noisy patterns are gated so they don't cry wolf: a generic assignment is
only a finding if its value looks random (Shannon entropy ≥ 3 bits/char), and a
13–16 digit run is only a card if it passes a Luhn checksum.

## API

```python
from secretscan import scan, has_secrets, redact, restore, scan_path, scan_diff

scan(text)            # -> [Finding(type, severity, match, start, end, line), ...]
has_secrets(text)     # -> bool   (use as a gate)
redact(text)          # -> (clean, mapping)   placeholder mode, reversible
redact(text, mode="mask")   # -> same-length '****'
restore(clean, mapping)     # -> exact original (placeholder mode)
scan_path("src/")     # -> {filepath: [Finding, ...]}   (skips binaries/.git/big files)
scan_diff(diff_text)  # -> [Finding, ...]   ADDED lines only ('+', not '+++')
```

Each `Finding.match` is **masked** (`AKIA…MPLE`) so the findings list is itself
safe to print or log. Overlapping hits are de-duplicated, keeping the
higher-severity / longer one — so a key in `OPENAI_KEY = "sk-…"` is reported as
an `openai_key`, not a vague `generic_secret`.

## CLI

```bash
secretscan [paths...]        # no paths -> read stdin
  --redact                   # print cleaned text instead of findings
  --mask                     # with --redact: '****' instead of [REDACTED_*]
  --json                     # findings as JSON
  --diff                     # treat stdin as a unified diff (added lines only)
```

Findings print as `severity  type  line N  <masked>`. **Exit status is 1 if
anything is found**, else 0.

Pre-commit hook:

```bash
#!/bin/sh
git diff --cached --unified=0 | secretscan --diff
```

## Layout

```
secretscan/
  detectors.py   the (name, severity, regex) table
  entropy.py     shannon / looks_random / luhn  (the gates)
  scan.py        scan() -> de-overlapped, masked Findings; has_secrets()
  redact.py      redact() / restore()  (exact round-trip in placeholder mode)
  files.py       scan_path() (walk a tree) / scan_diff() (added lines)
  cli.py         the `secretscan` command
```

MIT. Stdlib only — no dependencies, no network, no API keys. Regexes are best
effort: secretscan reduces accidental leaks, it is not a guarantee.
