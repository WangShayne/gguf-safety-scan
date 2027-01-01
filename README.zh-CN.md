# GGUF 模型文件安全扫描

[English](README.md) | [中文](README.zh-CN.md)

**从别处下载了 GGUF 模型？在运行时信任它之前，先扫一遍文件头和元数据里的危险信号——全程不加载模型。**

![Overview](docs/overview.png)

```mermaid
flowchart LR
  A[model.gguf] --> B[解析文件头 + 元数据 + 张量表]
  B --> C[检查：模板注入 · 结构一致性 · sha256]
  C --> D[风险报告]
```

## 快速开始

```bash
python3 gguf_safety_scan.py sample/clean.gguf        # risk=low，退出码 0
python3 gguf_safety_scan.py sample/suspicious.gguf   # risk=high，退出码 2
python3 gguf_safety_scan.py your-model.gguf --expected-sha256 <发布者哈希> --out-md report.md
```

退出码：`0` 低风险 · `3` 中风险 · `2` 高风险 · `1` 无法解析——可放进 CI 或下载脚本。

## 检查什么

- Magic/版本合理性、异常的计数与字符串长度（截断、篡改迹象）
- 架构名是否在已知架构清单内
- 元数据中的可疑字符串：URL、shell/代码模式、可执行文件引用、指令注入话术——**尤其是 `tokenizer.chat_template`**，它决定运行时发出的每一条提示词长什么样
- 张量表一致性：偏移是否在文件内、重名、零维度
- 可选：与发布者公布的 sha256 比对

## 诚实边界

- 只解析文件头/元数据，从不加载权重，**无法证明模型行为安全**或与宣称的训练一致。扫干净只代表「结构和元数据无危险信号」，不等于「安全」。
- GGUF 本身是数据格式（没有 pickle 那种代码执行）；真实风险是 chat template 提示注入、文件被篡改/截断、以及跑的根本不是你以为的那个文件。只从可信来源下载，并核对发布者哈希。

纯 Python 3 标准库。测试：`python3 -m unittest discover -s tests`（6 个测试）。
样例文件是由 `sample/make_sample.py` 生成的微型合成 GGUF。
