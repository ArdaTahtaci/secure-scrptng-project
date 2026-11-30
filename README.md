# Secure Coding Assistant: Local RAG on Ollama + Open WebUI

A CPU-only assistant that answers secure-coding questions and reviews vulnerable code. Its answers are grounded in a curated, versioned knowledge base, and every answer cites the cheat sheet, ASVS requirement, CWE or CVE it used.

| Component | Choice |
|---|---|
| LLM | `llama3.2:3b` (Q4_K_M, 2.0 GB) via Ollama, CPU, 4k context |
| Embeddings | `nomic-embed-text` (274 MB) via Ollama, pinned to CPU as `nomic-embed-text-cpu` |
| RAG engine / UI | Open WebUI v0.13.5 built-in Knowledge: hybrid BM25 + vector search, MiniLM cross-encoder reranker, top-4 chunks, citations |
| Knowledge base | 26 OWASP Cheat Sheets · 13 OWASP ASVS 5.0 chapters · 34 MITRE CWE (Top 25 2025 + 9) · 15 CVE records = 88 files, pinned and hashed |

**Install / connect to an existing Open WebUI:** see [INSTALL.md](INSTALL.md).
**Results and design:** see [docs/REPORT.md](docs/REPORT.md). Plan: [docs/PROJECT_PLAN.md](docs/PROJECT_PLAN.md).

```
corpus/processed/        knowledge base (Markdown, one file per sheet/chapter/CWE/CVE)
corpus/MANIFEST.csv      source URLs, pinned versions, licenses, sha256
scripts/build_corpus.py  download + preprocess (pinned, deterministic, --offline)
scripts/load_knowledge.py  configure Open WebUI, upload KB, create model preset (stdlib only)
openwebui/               system prompt, baseline prompt, RAG template, RAG settings
corpus/curated/          project-written code patterns per CWE (added to the CWE files)
eval/                    dev sets (4 + 10), validation (6), test set (14), runner, retrieval probe, summarizer, results/
```

Licenses: OWASP content is CC BY-SA 4.0. CWE and CVE content is used under the MITRE/CVE terms of use. See [corpus/NOTICE.md](corpus/NOTICE.md).
