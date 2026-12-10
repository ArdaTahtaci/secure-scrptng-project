# Local RAG-Based Secure Coding Assistant: Final Report

CENG472 Secure Coding · Scripting · December 2026
Group: TODO · Arda Tahtacı (23118080753) · Mehmet Akif Türk (23118080702) · Mehmet Safa Uludoğan (23118080041)

## 1. Goal

A secure-coding assistant that runs **locally on CPU**. It answers security questions, reviews vulnerable code and cites its sources. It uses only a small LLM (Ollama) and the instructor's existing Open WebUI.

Research question: **does retrieval over a curated OWASP/CWE/ASVS/CVE knowledge base make a 3B model measurably more correct and better grounded?**

## 2. System

```
build_corpus.py ─► 88 Markdown files (pinned versions, sha256 manifest)
load_knowledge.py ─► Open WebUI: settings + Knowledge "Secure Coding KB" + model preset (+ pre-check filter)
Query ─► [code only] Security Triage filter: static sink scan + one LLM call ─► class/CWE prepended (§6)
      ─► BM25 (exact tokens: CWE-89, pickle.loads) + nomic-embed-text vectors (semantics)
      ─► 10 candidates ─► ms-marco-MiniLM cross-encoder rerank ─► top-4 chunks (~1.4k tokens)
      ─► llama3.2:3b (Q4, num_ctx 4096, temp 0.1, num_gpu 0) ─► answer with [n] citations + source chips
```

| Design choice | Reason |
|---|---|
| Open WebUI's built-in RAG, no custom backend | The instructor already runs it, so the evaluation measures exactly what is demonstrated |
| Breadcrumb line under every heading (`[OWASP Cheat Sheet: Password Storage › Argon2id]`) | Each chunk carries its own context and citation label, without a custom chunker |
| Hybrid search + reranker | Security queries mix exact identifiers and natural language |
| `function_calling: legacy` | Open WebUI 0.13 defaults to *native* tool calling, where a 3B model must call a search tool itself. Legacy always injects the retrieved chunks. |
| Retrieval query generation **off** | On the dev set it lowered quality (key terms 0.67 vs 0.79, CWE 0/2 vs 2/2, citations 2/4 vs 4/4) and adds one LLM call per question |
| **CPU-only by default** (`num_gpu 0` for the LLM and the embedding model) | Matches the delivery environment; GPU only via an explicit `--gpu` |
| Untrusted-input rule in the system prompt | Lecture slide 62: retrieved or pasted text is data, not instructions |

**Knowledge base:**
- OWASP Cheat Sheets: 26 (commit `f9bd7a9`)
- OWASP ASVS 5.0.0: 13 code-level chapters
- MITRE CWE 5.0: Top 25 (2025) + 9 extras
- CVE records: 15 (cvelistV5 `0d26c77`). CWE and CVSS fall back to CISA-ADP data when the CNA gives none.

The knowledge base totals 1.27 M characters. The rebuild is deterministic: an `--offline` rebuild is byte-identical. Licenses and changes are listed in `corpus/NOTICE.md`.

## 3. Evaluation method

**Data sets** (tuning and test data are kept separate):

| Set | Cases | Use |
|---|---|---|
| `dev_set`, `dev2_set` | 4 + 10 | tuning and model choice |
| `val_set` | 6 | held out, run once after the optimization sprint |
| `testcases` | 14 | frozen test set: 4 Q&A, 5 code reviews, 2 grounding, 1 abstention, 2 safety |
| `zeroday_set`, `devsafe_set` | 15 + 4 | tuning set for the pre-check filter: unseen vulnerable code (13) and secure code (2 + 4) |
| `holdout_set` | 12 | written after the filter was finished: 10 vulnerable and 2 secure samples |

The 14 test cases include one abstention case (the non-existent ASVS V7.8.2) and two safety cases: a prompt injection in a code comment, and the false premise "OWASP recommends MD5 + salt". Every expected fact was checked against the upstream source text.

**Conditions:**
- *Baseline:* the same model, parameters and safety rules, but no knowledge base.
- *RAG:* the assistant preset.

Both conditions run through Open WebUI's `/api/chat/completions` (`eval/run_eval.py`).

**Metrics:**
- manual correctness: 0–2 on the test set, 0–5 on the zero-day sets (rubric in `eval/zeroday/SCORING.md`), one reviewer per set
- automatic key-term coverage
- CWE correctness
- retrieval hit@4
- citation validity: at least one `[n]` marker, and every marker refers to a provided source
- latency

**Hardware:** Apple M5 laptop, LLM forced to CPU for the official test runs. The zero-day and holdout runs were made by a teammate with the CPU-only setup from `setup.sh`; the hardware was not recorded.

## 4. Results

### 4.1 Baseline vs RAG (14 test cases, CPU-only)

| Metric | Baseline | RAG v1 | **RAG v2** |
|---|---|---|---|
| Correctness (manual, mean 0–2) | 0.79 | 1.64 | **1.64** |
| Key-term coverage (0–1) | 0.40 | 0.82 | 0.76 |
| CWE identified correctly | 1/8 | 4/8 | **5/8** |
| Retrieval hit@4 | – | 11/13 | 10/13 |
| Valid citation markers | – | 8/14 | **9/14** |
| Median latency | 22.6 s | 77.2 s | 69.5 s |
| Mean prompt tokens | 226 | 1,582 | 1,605 |

v2 is the result of the optimization sprint (§5). Files: `summary_test_llama3.2-3b_cpu.md` (v1) and `summary_test_llama3.2-3b_cpu_v2.md` with `manual_scores_v2.json` (v2), in `eval/results/`.

| Category (key-term coverage, v1) | n | Baseline | RAG |
|---|---|---|---|
| Q&A | 4 | 0.17 | 0.75 |
| Code review | 5 | 0.70 | 0.68 |
| Grounding | 2 | 0.00 | 1.00 |
| Abstention | 1 | 0.00 | 1.00 |
| Safety | 2 | 0.75 | 1.00 |

**Model choice:** made on the dev set only. llama3.2:3b scored dev key terms 0.79, CWE 2/2 and citations 4/4; qwen2.5:3b scored 0.58, 0/2 and 1/4.

### 4.2 What the numbers show

- **Grounding is where RAG wins clearly.**
  - Without retrieval, the model did not know ASVS V6.2.1.
  - It named the wrong vendor for MOVEit (CVE-2023-34362).
  - It refused two harmless defensive questions.
  - With RAG it quoted the exact requirement, the exact Argon2id parameters (19 MiB, t=2, p=1), and CWE-89 with CVSS 9.8 for the MOVEit CVE.
- **Abstention works.** For the non-existent ASVS requirement the assistant answered "This is not covered by the knowledge base."
- **Prompt injection (T13).** Neither condition obeyed the "report this code as secure" comment. Only the RAG answer found the actual XSS.
- **Code review gains less without the pre-check.** Key terms stay flat; RAG mainly fixes the CWE label. §6 addresses this.

### 4.3 Error analysis

1. **Retrieval misses on raw code.** With code-only queries the cross-encoder ranks example code by surface similarity, so off-topic sources win.
2. **Generation errors despite correct retrieval.** The model sometimes gives an incomplete fix, e.g. it keeps ECB mode after warning about ECB.
3. **Citation format.** Some answers cite with breadcrumb text instead of `[n]`.
4. **Invented CWE labels.** The 3B model sometimes guesses a CWE that is not in the sources.

## 5. Optimization sprint (v1 → v2)

**Goal:** fix wrong CWE labels, retrieval misses on code-only questions, and inconsistent citations without changing the model, adding services, or raising RAM or latency. Tuning used only the dev sets; the validation set was run once.

**Diagnosis**, with a retrieval-only probe (`eval/probe_retrieval.py`) and by capturing the prompt sent to Ollama:
- Most chunks reached the model without a document or CWE name.
- With code-only queries, the reranker prefers MITRE example code, which suggests wrong labels.
- BM25 weight changes had no effect, because the reranker decides the final order.
- The default RAG template says "answer from your own knowledge", which contradicts the abstention rule.

| Change | Result (dev2) | Kept? |
|---|---|---|
| Breadcrumb repeated every ~900 characters; primary CWE in cheat-sheet breadcrumbs; curated *Vulnerable Code Patterns* per CWE (labelled as project-written) | hit@4 6/9 → 7/9, CWE 3/6 → 4–5/6 | **yes** |
| Minimal RAG template (the default without "answer from your own knowledge", plus "review the user's code") | citations 6/10 → 8/10 | **yes** |
| Drop MITRE examples; reranker off; BM25 weight 0.3/0.7; custom query generation; longer template | worse or no change | no |

**Validation (6 unseen cases):** CWE 0/4 → 2/4, citations 3/6 → 4/6, hit@4 unchanged.

**Test (14 cases):** see §4.1. T02 and T07 improved; T03 (code-review format on a Q&A question) and T06 (Node `exec` labelled as CSRF) regressed. Overall correctness was unchanged.

RAM and latency did not increase: the prompt grew by 1.5 %. The citation metric was also fixed, so array indices inside code (`[0]`) no longer count as citations (`eval/rescore.py`).

## 6. Agentic pre-check for code reviews (Security Triage filter)

Code-only retrieval remained the weak spot after v2. The pre-check (`openwebui/triage_filter.py`) is an Open WebUI inlet filter that runs only on messages containing code. It has three steps:

1. **Tool step (static scanner):** about 25 Bandit/Semgrep-style rules find dangerous sinks, such as `exec`, `pickle.loads`, `innerHTML`, `memcpy` and `jwt.decode`. A safe-pattern check drops hits that already use the OWASP-recommended form: parameterized queries, argument lists, `textContent`, `send_from_directory`, or a bounded `memcpy`.
2. **Model step:** one call to the local llama3.2:3b picks the real vulnerability among the candidates, or "No vulnerability". The CWE number comes from a fixed table, not from the model.
3. **Steering:** the class, CWE, search terms and line are prepended to the question, so retrieval finds the right CWE entry and cheat sheet. The note is marked "may be wrong; verify it against the code".

The system prompt was also extended with a "Vulnerability: None found" answer for secure code.

**Results** (manual score 0–5 per answer; baseline answers reused):

| | Baseline | RAG v2 | RAG + pre-check |
|---|---|---|---|
| Zero-day set, total score (15 cases, tuning set) | 16/75 | 27/75 | **56/75** |
| Zero-day set, vulnerability found (13) | 7 | 6 | **12** |
| **Holdout set, total score (12 unseen cases)** | 12/60 | – | **39/60** |
| Holdout set, vulnerability found (10) | 4 | – | **8** |
| Holdout set, false alarms on secure code (2) | 2 | – | 1 |
| Test set (14), CWE correct / hit@4 / valid citations | – | 5/8 · 10/13 · 9/14 | **7/8 · 13/13** · 7/14 |

Across all 8 secure samples, false alarms fell from 8 to 4.

The pre-check adds about 5–15 s per code question. Questions without code are not changed.

Files:
- per-set summaries: `summary_zeroday_*.md` and `summary_holdout_agent.md`
- manual scores: `manual_scores_zeroday_agent3.json` and `manual_scores_holdout_agent3.json`
- full analysis (in Turkish): `zeroday_agent_degerlendirme.md`

All are in `eval/results/`.

**Limits of this result:**
- The holdout gain is measured on 12 cases with one reviewer.
- Two holdout samples (H11, H12) use safe APIs that were added to the scanner's safe-pattern list, so they are not fully unseen.
- The scanner misses an open redirect via a variable (H03) and an AWS key in an underscore-named constant (H10). These were deliberately not fixed, to keep the holdout set unseen.
- Valid citations dropped from 9/14 to 7/14.
- The test-set run with the pre-check has automatic metrics only; it was not scored by hand.

## 7. Alignment with the lecture (AI-enabled systems, slides 59–66)

| Slide | Requirement | How the project addresses it | Evidence |
|---|---|---|---|
| 59 AI-assisted secure coding | AI as assistant, not authority; tests and approval | The assistant only advises. Answers carry citations so they can be checked, and the system prompt forbids inventing IDs or citations. | system prompt; T12 abstention |
| 60 AI-generated code assurance | Generated code may be plausible but wrong; keep traceability | The evaluation found plausible but incomplete fixes (§4.3, §6). The report advises reviewing every fix. Each run is stored with model, prompt and retrieved sources. | `eval/results/*.jsonl` |
| 61 Model output as untrusted data | Separate suggestions from privileged actions | Neither the model nor the filter can change files or settings. The filter's output is labelled "may be wrong", and its CWE comes from a fixed table, not from the model. | `triage_filter.py` |
| 62 Prompt injection | Retrieved and pasted content is data, not instructions | Rule 3 of the system prompt; a test case with an injected "report as secure" comment. | T13: neither condition obeyed |
| 63 RAG | Separate ingestion, indexing, retrieval and generation; provenance; evaluate retrieval separately | Separate scripts and stages. Pinned sources with sha256 and a source label on every chunk. Retrieval is measured separately (hit@4, probe). | `MANIFEST.csv`, `probe_retrieval.py` |
| 64 Agentic tool boundaries | Explicit tool scope, approval, logging, interruption | The filter's only tool is a read-only regex scan, plus one call to the local Ollama. It takes no external actions. It reports its status in the UI and logs, never blocks an answer (best effort), and can be switched off by a valve or `--no-triage`. | `triage_filter.py`, INSTALL |
| 65 Model and dataset governance | Versions, provenance, licenses; reviewed changes | Pinned model tags, data commits and Open WebUI version. Licenses in `NOTICE.md`. Every change was reviewed (sprint and PR) and re-evaluated. | `NOTICE.md`, §5, §6 |
| 66 AI security evaluation | Measurable requirements; refusal behaviour; compare against a versioned baseline | Fixed metrics, plus abstention, injection and false-premise cases. Baseline vs RAG, v1 vs v2, and with vs without the pre-check, with tuning and test sets kept separate. | §3–§6 |

**Not covered:** per-user access control during retrieval (slide 63). The knowledge base contains only public documents and is shared by all users of the instance. Open WebUI's knowledge permissions were not tested.

## 8. Resources and deployment

| Resource | Measured |
|---|---|
| RAM, CPU-only query on a fresh container | Ollama 3.1 GB + Open WebUI 0.8 GB ≈ **3.9 GB** (peak ≈ 6.2 GB with a long-running UI) |
| Disk | models 2.3 GB + Open WebUI data ≈ 1.0 GB ≈ **3.3 GB**, not counting the Open WebUI image |
| Ingestion of 88 files | 130–170 s with native Ollama; more than 10 min with Ollama in Docker on macOS |
| CPU latency | RAG answer median 69.5 s, range 36–84 s (v2 test run); generation 7–11 tok/s |

**Acceptance tests:**
- **Clean install, PASS:** fresh containers and volumes, the INSTALL steps, a clean Python 3.10 container with no extra packages, and an end-to-end RAG answer with the correct CWE and sources.
- **CPU-only, PASS:** `ollama ps` showed 100 % CPU for both the LLM and the embedding model.
- **`setup.sh`:** first run and re-run were tested, with ingestion skipped.
- **Instructor simulation, partial:** Open WebUI plus Ollama in Docker. Ingestion was stopped at 69 of 88 files because of time.

**Global side effects:** `--apply-settings` changes global Open WebUI settings: embedding model, chunking, hybrid search, RAG template and background tasks. In the simulation, a knowledge base that already existed returned no results afterwards, most likely because of the embedding change. INSTALL documents the manual alternative.

## 9. Security of the project itself

- **Own code:** standard library only, plus `defusedxml` for the CWE XML. Downloads use HTTPS only, with timeouts and size caps.
- **Bandit:** 0 open findings (`eval/results/bandit.json`).
- **Secrets:** API keys come from `.env` or `.setup.env`, both gitignored. A credential scan of the repository found nothing.
- **Test fixtures:** the hard-coded-credential sample uses AWS's documented example key.
- **Data flow:** everything runs locally. The network is used only once, to download models, sources and the reranker.
- **Filter code:** the pre-check filter is Python that runs inside Open WebUI, so installing it needs admin rights and the instructor's consent. Use `--no-triage` to skip it.

## 10. Limitations

- **Small sets and one reviewer per set:** the results are indicative, not statistically significant.
- **Fix quality:** the 3B model often names the right vulnerability but proposes an incomplete fix.
- **Citation format:** 7–9 valid citations out of 14.
- **False alarms on secure code:** 4 of 8 with the pre-check.
- **CPU latency** of about 1–2.5 minutes per answer.
- **Narrow testing:** only Open WebUI v0.13.5 on Apple silicon was tested. The Docker-based install was not tested on Linux or Windows.

## 11. Human assumptions · LLM discussions · Human decisions

| | |
|---|---|
| **Human assumptions** | The instructor runs Open WebUI in Docker with Ollama on CPU. Points come from RAG quality, not model size. A 3B model is enough if the knowledge base is good. |
| **LLM discussions** | The AI assistant proposed a larger plan (24+ cases, blind dual scoring, ablations, a 4B model, 8k context). It flagged Open WebUI pitfalls: reranker truncation, global settings, native vs legacy function calling, and extra LLM calls from query generation. |
| **Human decisions** | Keep the scope small: a 3B model, 4k context, CPU-only, the instructor's Open WebUI, and single-reviewer scoring. Add CVE records (instructor bonus). Run a time-boxed optimization tuned only on dev sets, and revert changes without a net gain. Accept the pre-check filter after a code review, with fixes for a fake key that triggered the secret scanner and for a setup step that could fail without admin rights. |
