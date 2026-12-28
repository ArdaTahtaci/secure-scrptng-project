# Secure Coding Assistant: Local RAG on Ollama + Open WebUI

A CPU-only assistant that answers secure-coding questions and reviews vulnerable code. Its answers are grounded in a curated, versioned knowledge base, and every answer cites the cheat sheet, ASVS requirement, CWE or CVE it used.

| Component | Choice |
|---|---|
| LLM | `llama3.2:3b` (Q4_K_M, 2.0 GB) via Ollama, CPU, 4k context |
| Embeddings | `nomic-embed-text` (274 MB) via Ollama, pinned to CPU as `nomic-embed-text-cpu` |
| RAG engine / UI | Open WebUI v0.13.5 built-in Knowledge: hybrid BM25 + vector search, MiniLM cross-encoder reranker, top-4 chunks, citations |
| Knowledge base | 26 OWASP Cheat Sheets · 13 OWASP ASVS 5.0 chapters · 34 MITRE CWE (Top 25 2025 + 9) · 15 CVE records = 88 files, pinned and hashed |

## Team

CENG472 Secure Coding · Group: TODO

| Name | Student ID |
|---|---|
| Arda Tahtacı | 23118080753 |
| Mehmet Akif Türk | 23118080702 |
| Mehmet Safa Uludoğan | 23118080041 |

**Submission:** final report in [docs/REPORT.md](docs/REPORT.md); RAG package in [RAG.zip](RAG.zip), with its instructions in [RAG.md](RAG.md).

## Quick start (teammates)

Needs Docker (running, with 6 GB+ RAM), Python 3.10+, about 10 GB free disk and an internet connection.

```bash
git clone https://github.com/ArdaTahtaci/secure-scrptng-project.git
cd secure-scrptng-project
./setup.sh
```

The script starts Open WebUI and Ollama in their own Docker containers (`sca-webui`, `sca-ollama`, port 3080), downloads the models, applies the CPU-only RAG settings and loads the knowledge base. It does not touch other Open WebUI/Ollama installations. The first run takes 15–30 minutes (downloads plus embedding 88 files on the CPU). If it stops, run it again: it continues where it left off.

**Verify**
1. Open http://localhost:3080 and log in with the account printed at the end (also saved in `.setup.env`).
2. Pick **Secure Coding Assistant** and ask: `Review this code: cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")`. The answer should name SQL injection (CWE-89) and show source chips. On CPU an answer takes about 1–2 minutes.
3. Workspace → Knowledge → **Secure Coding KB** should list 88 files.
4. `docker exec sca-ollama ollama ps` should show `100% CPU`.

**Options and cleanup**
- Port in use: `WEBUI_PORT=3081 ./setup.sh`
- Stop: `docker stop sca-webui sca-ollama` (start again with `./setup.sh`)
- Remove everything: `docker rm -f sca-webui sca-ollama && docker volume rm sca-webui sca-ollama && docker network rm sca-net`
- **Windows:** install Docker Desktop with the WSL 2 backend, then clone and run `./setup.sh` inside a WSL 2 (Ubuntu) terminal. Not tested on Windows.
- **Linux:** your user must be allowed to run `docker` without sudo.

**Connect to an existing Open WebUI (instructor setup):** see [INSTALL.md](INSTALL.md).
**Results and design:** see [docs/REPORT.md](docs/REPORT.md). Plan: [docs/PROJECT_PLAN.md](docs/PROJECT_PLAN.md).

```
corpus/processed/        knowledge base (Markdown, one file per sheet/chapter/CWE/CVE)
corpus/MANIFEST.csv      source URLs, pinned versions, licenses, sha256
setup.sh                 one-step local install in Docker (teammates)
scripts/build_corpus.py  download + preprocess (pinned, deterministic, --offline)
scripts/load_knowledge.py  configure Open WebUI, upload KB, create model preset (stdlib only)
tests/                   unit tests for the pre-check filter: python -m unittest discover -s tests -v
openwebui/               system prompt, baseline prompt, RAG template, RAG settings, pre-check filter
corpus/curated/          project-written code patterns per CWE (added to the CWE files)
eval/                    dev sets (4 + 10), validation (6), test set (14), zero-day sets (15 + 4 + 12), runner, retrieval probe, summarizer, results/
```

**License:** the project's code is MIT ([LICENSE](LICENSE)). The knowledge base keeps its original licenses: OWASP content is CC BY-SA 4.0, and CWE and CVE content is used under the MITRE/CVE terms of use. See [corpus/NOTICE.md](corpus/NOTICE.md).
