# GGUF Safety Scan

[English](README.md) | [中文](README.zh-CN.md)

**Downloaded a GGUF model from somewhere? Scan its header and metadata for red flags before your runtime trusts it — without loading the model.**

![Overview](docs/overview.png)

```mermaid
flowchart LR
  A[model.gguf] --> B[parse header + metadata + tensor table]
  B --> C[checks: template injection · structure · sha256]
  C --> D[risk report]
```

## Quick start

```bash
python3 gguf_safety_scan.py sample/clean.gguf        # risk=low, exit 0
python3 gguf_safety_scan.py sample/suspicious.gguf   # risk=high, exit 2
python3 gguf_safety_scan.py your-model.gguf --expected-sha256 <publisher hash> --out-md report.md
```

Exit codes: `0` low · `3` medium · `2` high · `1` unreadable — usable in CI
or a download script.

## What it checks

- Magic/version sanity, implausible counts/string lengths (truncation, tampering)
- Architecture name against known architectures
- Suspicious strings in metadata: URLs, shell/code patterns, executable
  references, instruction-injection phrasing — **especially in
  `tokenizer.chat_template`**, which shapes every prompt your runtime sends
- Tensor table consistency: offsets inside the file, duplicate names, zero dims
- Optional sha256 comparison against the publisher's hash

## Honest limits

- Header/metadata only. It never loads weights and **cannot prove a model
  behaves safely** or matches its claimed training. A clean scan means
  "no structural or metadata red flags", not "safe".
- GGUF itself is a data format (no pickle-style code execution); the real
  risks are prompt injection via chat template, tampered/truncated files,
  and simply running a file that is not what you were told. Only download
  from sources you trust and verify the publisher hash.

Python 3 stdlib only. Tests: `python3 -m unittest discover -s tests` (6 tests).
Sample files are tiny synthetic GGUFs built by `sample/make_sample.py`.
