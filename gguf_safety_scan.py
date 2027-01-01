#!/usr/bin/env python3
"""Scan a GGUF model file's header/metadata for safety signals — without
loading or executing the model.

GGUF is a data format (no pickle-style code execution), but a downloaded
model can still carry prompt-injection in its chat template, misleading
metadata, truncated/tampered tensors, or simply not be the file you think
it is. This tool parses the header, metadata KV pairs and tensor table,
checks structural consistency, flags suspicious strings, and reports a
risk level with honest limits. It cannot prove a model behaves safely.

GGUF layout (v2/v3): magic 'GGUF', u32 version, u64 tensor_count,
u64 metadata_kv_count, then KV pairs, then tensor infos, then tensor data
aligned to general.alignment (default 32).
"""
import argparse, hashlib, json, re, struct, sys
from pathlib import Path

# GGUF metadata value types
TYPES = {0: ("u8", 1), 1: ("i8", 1), 2: ("u16", 2), 3: ("i16", 2),
         4: ("u32", 4), 5: ("i32", 4), 6: ("f32", 4), 7: ("bool", 1),
         8: ("str", None), 9: ("array", None), 10: ("u64", 8),
         11: ("i64", 8), 12: ("f64", 8)}
FMT = {"u8": "<B", "i8": "<b", "u16": "<H", "i16": "<h", "u32": "<I",
       "i32": "<i", "f32": "<f", "bool": "<B", "u64": "<Q", "i64": "<q",
       "f64": "<d"}
KNOWN_ARCH = {"llama", "qwen2", "qwen3", "qwen2moe", "qwen3moe", "mistral",
              "gemma", "gemma2", "gemma3", "phi3", "phi2", "falcon", "gpt2",
              "gptneox", "mpt", "bloom", "stablelm", "deepseek2", "command-r",
              "starcoder2", "bert", "nomic-bert", "t5", "rwkv6", "mamba"}
SUSPICIOUS = [
    (re.compile(r"https?://[^\s\"']+", re.I), "URL in metadata"),
    (re.compile(r"\b(curl|wget|powershell|cmd\.exe|/bin/(ba)?sh|eval\(|exec\(|"
                r"subprocess|os\.system|base64\s+-d)\b", re.I), "shell/code pattern"),
    (re.compile(r"(ignore (all )?(previous|prior) instructions|system prompt|"
                r"you must (always|never)|do not tell the user)", re.I),
     "instruction-injection phrasing"),
    (re.compile(r"(\.exe|\.dll|\.so|\.bat|\.ps1|\.sh)\b", re.I),
     "executable filename reference"),
]
MAX_STR = 1 << 24  # refuse absurd string lengths instead of OOMing


class Reader:
    def __init__(self, data): self.d, self.pos = data, 0
    def take(self, n):
        if self.pos + n > len(self.d):
            raise ValueError("unexpected end of file (truncated header?)")
        b = self.d[self.pos:self.pos + n]; self.pos += n; return b
    def u32(self): return struct.unpack("<I", self.take(4))[0]
    def u64(self): return struct.unpack("<Q", self.take(8))[0]
    def string(self):
        n = self.u64()
        if n > MAX_STR:
            raise ValueError(f"implausible string length {n}")
        return self.take(n).decode("utf-8", errors="replace")
    def value(self, vtype, depth=0):
        if vtype not in TYPES:
            raise ValueError(f"unknown metadata value type {vtype}")
        name, size = TYPES[vtype]
        if name == "str":
            return self.string()
        if name == "array":
            if depth > 3: raise ValueError("array nested too deep")
            etype, count = self.u32(), self.u64()
            if count > 10_000_000:
                raise ValueError(f"implausible array length {count}")
            # Token arrays can be huge; keep a preview, skip the rest cheaply.
            if etype in TYPES and TYPES[etype][1]:
                step = TYPES[etype][1]
                keep = min(count, 8)
                vals = [struct.unpack(FMT[TYPES[etype][0]], self.take(step))[0]
                        for _ in range(keep)]
                self.take(step * (count - keep))
                return {"array_len": count, "preview": vals}
            vals = [self.value(etype, depth + 1) for _ in range(min(count, 8))]
            for _ in range(count - len(vals)):
                self.value(etype, depth + 1)
            return {"array_len": count, "preview": vals}
        return struct.unpack(FMT[name], self.take(size))[0]


def parse_header(data):
    r = Reader(data)
    magic = r.take(4)
    if magic != b"GGUF":
        raise ValueError(f"not a GGUF file (magic {magic!r})")
    version, tensor_count, kv_count = r.u32(), r.u64(), r.u64()
    if version not in (2, 3):
        raise ValueError(f"unsupported GGUF version {version}")
    if tensor_count > 1_000_000 or kv_count > 100_000:
        raise ValueError("implausible tensor/metadata counts")
    meta, dup_keys = {}, []
    for _ in range(kv_count):
        key = r.string(); vtype = r.u32()
        if key in meta: dup_keys.append(key)
        meta[key] = r.value(vtype)
    tensors = []
    for _ in range(tensor_count):
        name = r.string(); n_dims = r.u32()
        if n_dims > 8: raise ValueError(f"implausible tensor dims {n_dims}")
        dims = [r.u64() for _ in range(n_dims)]
        ggml_type, offset = r.u32(), r.u64()
        tensors.append({"name": name, "dims": dims,
                        "ggml_type": ggml_type, "offset": offset})
    return {"version": version, "metadata": meta, "tensors": tensors,
            "header_end": r.pos, "duplicate_keys": dup_keys}


def scan(path, expected_sha256=None):
    data = Path(path).read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    findings = []  # (level, message) level: high/medium/low/info
    try:
        h = parse_header(data)
    except ValueError as e:
        return {"file": str(path), "size": len(data), "sha256": sha,
                "risk": "unreadable", "findings": [["high", str(e)]],
                "metadata": {}, "tensor_count": 0}
    meta, tensors = h["metadata"], h["tensors"]
    arch = meta.get("general.architecture")
    if not arch:
        findings.append(["medium", "no general.architecture in metadata"])
    elif str(arch).lower() not in KNOWN_ARCH:
        findings.append(["medium", f"unfamiliar architecture {arch!r} — "
                                   "verify your runtime supports it"])
    else:
        findings.append(["info", f"architecture: {arch}"])
    for key in ("general.name", "general.basename", "general.quantization_version"):
        if key in meta:
            findings.append(["info", f"{key}: {meta[key]}"])
    # Suspicious strings anywhere in string metadata (incl. chat template).
    for key, val in meta.items():
        texts = [val] if isinstance(val, str) else []
        if isinstance(val, dict):
            texts = [x for x in val.get("preview", []) if isinstance(x, str)]
        for t in texts:
            for pat, label in SUSPICIOUS:
                m = pat.search(t)
                if m:
                    level = "high" if key == "tokenizer.chat_template" else "medium"
                    findings.append([level, f"{label} in {key}: "
                                            f"…{t[max(0, m.start()-30):m.end()+30]!r}…"])
    if h["duplicate_keys"]:
        findings.append(["medium", f"duplicate metadata keys {h['duplicate_keys']} "
                                   "— parser-desync risk"])
    if "tokenizer.chat_template" in meta:
        findings.append(["info", "chat template present — read it before use; "
                                 "it shapes every prompt your runtime sends"])
    # Structural consistency: offsets inside the file, no overlap explosion.
    alignment = meta.get("general.alignment", 32)
    if not isinstance(alignment, int) or alignment <= 0 or alignment & (alignment - 1):
        findings.append(["medium", f"odd general.alignment {alignment!r}"])
        alignment = 32
    data_start = (h["header_end"] + alignment - 1) // alignment * alignment
    padding = data[h["header_end"]:data_start]
    if any(padding):
        findings.append(["medium", "non-zero bytes in header padding — "
                                   "possible hidden payload"])
    if tensors:
        max_off = max(t["offset"] for t in tensors)
        if data_start + max_off >= len(data):
            findings.append(["high", "tensor offset points at/past end of file "
                                     "— truncated or tampered file"])
        names = [t["name"] for t in tensors]
        if len(set(names)) != len(names):
            findings.append(["medium", "duplicate tensor names"])
        zero = [t["name"] for t in tensors if 0 in t["dims"]]
        if zero:
            findings.append(["medium", f"tensors with a zero dimension: {zero[:5]}"])
    else:
        findings.append(["medium", "no tensors in file"])
    if expected_sha256:
        if sha.lower() == expected_sha256.lower():
            findings.append(["info", "sha256 matches the expected hash"])
        else:
            findings.append(["high", "sha256 does NOT match the expected hash — "
                                     "this is not the file you were told it is"])
    levels = {f[0] for f in findings}
    risk = ("high" if "high" in levels else
            "medium" if "medium" in levels else "low")
    return {"file": str(path), "size": len(data), "sha256": sha,
            "version": h["version"], "risk": risk, "findings": findings,
            "metadata_keys": sorted(meta), "tensor_count": len(tensors),
            "architecture": arch}


def render_md(rep):
    lines = ["# GGUF safety scan", "",
             f"- File: `{rep['file']}` ({rep['size']} bytes)",
             f"- SHA-256: `{rep['sha256']}`",
             f"- Tensors: {rep['tensor_count']} · Architecture: {rep.get('architecture')}",
             f"- **Risk: {rep['risk']}**", "", "## Findings"]
    icon = {"high": "🔴", "medium": "🟠", "low": "🟡", "info": "ℹ️"}
    for level, msg in rep["findings"]:
        lines.append(f"- {icon.get(level, '')} [{level}] {msg}")
    lines += ["", "## Honest limits",
              "- Scope: HEADER_ONLY / WEIGHTS_UNSCANNED. This parses "
              "header/metadata only. It never loads weights and "
              "cannot prove the model behaves safely, is uncensored/censored, "
              "or was trained on what the metadata claims.",
              "- A clean scan means 'no structural or metadata red flags', "
              "not 'safe'. Only download from sources you trust and compare "
              "the sha256 with the publisher's hash (--expected-sha256)."]
    return "\n".join(lines) + "\n"


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("file")
    p.add_argument("--expected-sha256")
    p.add_argument("--out-md"), p.add_argument("--out-json")
    a = p.parse_args(argv)
    rep = scan(a.file, a.expected_sha256)
    if a.out_md: Path(a.out_md).write_text(render_md(rep), encoding="utf-8")
    if a.out_json: Path(a.out_json).write_text(
        json.dumps(rep, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    print(f"risk={rep['risk']} tensors={rep['tensor_count']} sha256={rep['sha256'][:16]}…")
    for level, msg in rep["findings"]:
        print(f"  [{level}] {msg}")
    return {"low": 0, "medium": 3, "high": 2, "unreadable": 1}[rep["risk"]]


if __name__ == "__main__":
    sys.exit(main())
