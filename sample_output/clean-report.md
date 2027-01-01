# GGUF safety scan

- File: `gguf-safety-scan/sample/clean.gguf` (800 bytes)
- SHA-256: `3f6f2bf959439bb68025de5e457be4548ad3225325bb7d0cb2ab57c996ac0d60`
- Tensors: 1 · Architecture: llama
- **Risk: low**

## Findings
- ℹ️ [info] architecture: llama
- ℹ️ [info] general.name: Tiny Demo
- ℹ️ [info] chat template present — read it before use; it shapes every prompt your runtime sends

## Honest limits
- Scope: HEADER_ONLY / WEIGHTS_UNSCANNED. This parses header/metadata only. It never loads weights and cannot prove the model behaves safely, is uncensored/censored, or was trained on what the metadata claims.
- A clean scan means 'no structural or metadata red flags', not 'safe'. Only download from sources you trust and compare the sha256 with the publisher's hash (--expected-sha256).
