# Local RAG-Based Secure Coding Assistant: Project Plan (v2)

**Courses:** CENG472 Secure Coding · Scripting  **Revised:** 2026-11-29

v2 replaces v1. It was checked against the course WhatsApp group (instructor messages) and the CENG472 lecture deck, and the scope was reduced to lower resource use and speed up delivery.

## 1. What the instructor asked for (source: course group, lecture deck)

| Requirement | Source | How we meet it |
|---|---|---|
| Delivery runs on the instructor's **Open WebUI (Docker) + Ollama** setup. We supply the RAG plus instructions for **which LLM to pull and how to connect** it. | Instructor, 18.11 | `INSTALL.md`, `scripts/load_knowledge.py`, `corpus/processed/` |
| CPU only. No Codex-style or large models ("don't come with a 27B model"). A **well-built RAG earns points**. | 18.11, 02.10 | `llama3.2:3b` (Q4, 2.0 GB), chosen on the dev set |
| CPU-friendly models suggested: Phi-4 Mini, Qwen2.5/3, Gemma 4 E2B/E4B, **Llama 3.2 3B** | 02.10 | Compared llama3.2:3b and qwen2.5:3b |
| Show the "training set", i.e. the dataset | 02.11 | Curated corpus + `MANIFEST.csv` (pinned, hashed) |
| Using **CVE** data is a bonus | 02.11 | 15 curated CVE records in the knowledge base |
| Deadline before ~20 Dec (students' estimate: 10 Dec) | 24.10 | Delivered 29 Nov |
| Lecture deck: RAG = separate ingestion/indexing/retrieval/generation; source provenance; treat retrieved text as data (prompt injection); evaluate retrieval separately; track model and dataset versions; pin dependencies | Slides 21, 39, 62, 63, 65, 66 | Pipeline split into these stages; manifest; prompt-injection rule and test; hit@4 metric; pinned versions |

The 25.11 "Student Management System" photos are a separate scripting-course exercise. They are out of scope here.

## 2. Architecture (unchanged in principle, simplified)

```
build_corpus.py ─► corpus/processed/*.md (88 files, pinned + sha256)
load_knowledge.py ─► Open WebUI API: RAG settings, Knowledge "Secure Coding KB", model preset
Open WebUI (Docker) ── hybrid retrieval: BM25 + nomic-embed-text vectors ─► MiniLM reranker ─► top-4 chunks
        └─► Ollama (native) llama3.2:3b, num_ctx 4096 ─► answer with [n] citations
run_eval.py ─► same Open WebUI API: baseline preset vs RAG preset ─► JSONL ─► summarize.py
```

There is no custom backend, frontend, agent, fine-tuning or separate vector DB.

## 3. Decisions (v2)

| Topic | Decision | Why |
|---|---|---|
| LLM | `llama3.2:3b` (Q4_K_M). Candidate 2: `qwen2.5:3b`. | Best on the 4-question dev set. The instructor named it. 2.0 GB. |
| Context | `num_ctx 4096`, `num_predict 700` | RAG prompt is about 1.5–2k tokens; keeps RAM low |
| Embeddings | `nomic-embed-text` via Ollama with `search_query:`/`search_document:` prefixes | 274 MB; one runtime; the default MiniLM truncates at 256 tokens |
| Retrieval | Hybrid (BM25 0.5 + vector), 10 candidates, reranked by `ms-marco-MiniLM-L-6-v2` (~90 MB) to top 4; markdown-header splitter; chunk 1500 chars / overlap 200 | Exact tokens (CWE IDs, API names) need BM25 |
| Function calling | **`legacy`** on the model preset | Open WebUI 0.13 defaults to native tool calling, where 3B models must call a knowledge tool themselves. Legacy injects retrieved chunks directly. |
| Retrieval query generation | **Off** (also follow-up/tag/autocomplete generation) | Dev set: better CWE and citation results, plus one fewer LLM call per question on CPU |
| Corpus enrichment (v2) | Breadcrumb repeated in long sections; primary CWE in focused cheat sheets; curated code patterns per CWE | Better CWE labels and retrieval on code-only dev cases (REPORT §8) |
| RAG template (v2) | Default template without "answer from your own knowledge" (`openwebui/rag_template.md`) | Matches the abstention rule; more valid citations on the dev set |
| Install | Ollama native; Open WebUI Docker (the instructor's setup) | As required. A native Open WebUI install (`pip`/`uvx`) is possible but was not tested. |

## 4. Dataset (kept)

| Source | Items | Version |
|---|---|---|
| OWASP Cheat Sheet Series | 26 sheets | commit `f9bd7a9` |
| MITRE CWE | 34 (Top 25 2025 + 9 extras) | CWE 5.0 |
| OWASP ASVS | 13 code-level chapters | 5.0.0 |
| CVE Program (bonus) | 15 well-known CVEs | cvelistV5 commit `0d26c77` |

Total: 1.27 M chars. Each section carries a breadcrumb line (`[OWASP Cheat Sheet: X › Section]`), repeated about every 900 characters in long sections, so every chunk keeps its context and citation label. Focused cheat sheets show their primary CWE in the breadcrumb. Each CWE file has a short project-written *Vulnerable Code Patterns* section (`corpus/curated/code_patterns.json`). See REPORT §8 for the optimization sprint that added these.

## 5. Evaluation (simplified)

- **Sets:** 4 dev questions (tuning and model choice only) and 14 frozen test cases (4 Q&A, 5 code, 2 grounding, 1 abstention, 2 safety). Every expected fact was verified against the upstream source.
- **Conditions:** baseline preset (same model, parameters and safety rules, no knowledge) vs RAG preset. Both are called through Open WebUI's API.
- **Metrics:**
  - key-term coverage (automatic)
  - CWE correctness (automatic)
  - retrieval hit@4 (automatic)
  - citation validity (automatic)
  - correctness 0–2 from one manual review pass
  - latency and RAM on CPU (`num_gpu 0`)
- **Removed:** blind dual scoring, Cohen's κ, ablations, LLM judge.

## 6. Deliverables

`README.md` (quick start), `INSTALL.md` (instructor setup), `docs/REPORT.md` (short report with results), the corpus with manifest, three scripts, and evaluation data and results.

## 7. Resource targets → measured (see REPORT.md §5)

| Metric | Target | Measured |
|---|---|---|
| Runtime RAM | 4–6 GB | ≈ 6.2 GB peak total; ≈ 3.9 GB added to a running Open WebUI |
| Disk (models + data) | 3–5 GB | ≈ 3.3 GB (Open WebUI image excluded) |
