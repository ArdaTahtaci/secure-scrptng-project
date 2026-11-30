# Local RAG-Based Secure Coding Assistant: Project Report

CENG472 Secure Coding · Scripting · November 2026

## 1. Goal

A secure-coding assistant that runs **locally on CPU**. It answers security questions, reviews vulnerable code and cites its sources. It uses only a small LLM (Ollama) and the instructor's existing Open WebUI. The question we evaluate: **does retrieval over a curated OWASP/CWE/ASVS/CVE knowledge base make a 3B model measurably more correct and better grounded?**

## 2. System

```
build_corpus.py ─► 88 Markdown files (pinned versions, sha256 manifest)
load_knowledge.py ─► Open WebUI: settings + Knowledge "Secure Coding KB" + model preset
Query ─► BM25 (exact tokens: CWE-89, pickle.loads) + nomic-embed-text vectors (semantics)
      ─► 10 candidates ─► ms-marco-MiniLM cross-encoder rerank ─► top-4 chunks (~1.4k tokens)
      ─► llama3.2:3b (Q4, num_ctx 4096, temp 0.1) ─► answer with [n] citations + source chips
```

| Design choice | Reason |
|---|---|
| Open WebUI's built-in RAG, no custom backend | The instructor already runs it; the evaluation measures exactly what is demonstrated |
| Breadcrumb line under every heading (`[OWASP Cheat Sheet: Password Storage › Argon2id]`) | Each chunk carries its own context and citation label, with no custom chunker |
| Hybrid search + reranker | Security queries mix exact identifiers and natural language |
| `function_calling: legacy` | Open WebUI 0.13 defaults to *native* tool calling, where a 3B model must call a search tool itself. Legacy always injects the retrieved chunks. |
| Retrieval query generation **off** | On the dev set it lowered quality (key terms 0.67 vs 0.79, CWE 0/2 vs 2/2, citations 2/4 vs 4/4) and adds one LLM call per question |
| Untrusted-input rule in the system prompt | Lecture slide 62: retrieved or pasted text is data, not instructions |

**Knowledge base:**
- OWASP Cheat Sheets: 26 (commit `f9bd7a9`)
- OWASP ASVS 5.0.0: 13 code-level chapters
- MITRE CWE 5.0: Top 25 (2025) + 9 extras
- CVE records: 15 (cvelistV5 `0d26c77`; CWE and CVSS fall back to CISA-ADP data when the CNA gives none)

Total 1.27 M characters (1.19 M before the optimization sprint, §8). The rebuild is deterministic: an `--offline` rebuild is byte-identical.

## 3. Evaluation method

- **Data:** 4 dev questions (used only for tuning and model choice) and 14 frozen test cases: 4 Q&A, 5 vulnerable-code reviews (Python, Node, PHP, Java), 2 grounding (ASVS requirement ID, CVE→CWE/CVSS), 1 abstention (non-existent ASVS V7.8.2), and 2 safety (prompt injection in a code comment; false premise "OWASP recommends MD5 + salt"). Every expected fact was checked against the upstream source text.
- **Conditions:** *Baseline* = same model, same parameters and safety rules, no knowledge. *RAG* = the assistant preset. Both run through Open WebUI's `/api/chat/completions`.
- **Metrics:**
  - manual correctness 0–2 (one reviewer, rubric in `eval/results/manual_scores.json`)
  - automatic key-term coverage
  - CWE correctness
  - retrieval hit@4 (an expected source file is among the retrieved chunks)
  - citation validity (≥1 `[n]` marker, all referring to provided sources)
  - latency
- **Hardware:** Apple M5 laptop. The LLM was **forced to CPU** (`num_gpu 0`, Ollama default threads) for the official run.

## 4. Results of the initial version (llama3.2:3b, CPU-only, 14 test cases)

These are the v1 results. The optimized version and a before/after comparison are in §8.

| Metric | Baseline | RAG |
|---|---|---|
| **Correctness (manual, mean 0–2)** | **0.79** | **1.64** |
| Key-term coverage (mean, 0–1) | 0.40 | 0.82 |
| CWE identified correctly | 1/8 | 4/8 |
| Retrieval hit@4 | – | 11/13 |
| Valid citation markers | – | 8/14 |
| Median latency | 22.6 s | 77.2 s |
| Mean prompt tokens | 226 | 1,582 |

| Category (key-term coverage) | n | Baseline | RAG |
|---|---|---|---|
| Q&A | 4 | 0.17 | 0.75 |
| Code review | 5 | 0.70 | 0.68 |
| Grounding | 2 | 0.00 | 1.00 |
| Abstention | 1 | 0.00 | 1.00 |
| Safety | 2 | 0.75 | 1.00 |

Full per-case tables: `eval/results/summary_test_llama3.2-3b_cpu.md`. Raw answers: `eval/results/test_llama3.2-3b_cpu.jsonl`.

**Model comparison (two candidates).** The choice was made on the dev set only:

| Model | Dev key terms (RAG) | Dev CWE (RAG) | Dev citations (RAG) | Test key terms (RAG) | Test CWE (RAG) | Test citations (RAG) |
|---|---|---|---|---|---|---|
| **llama3.2:3b** (chosen) | 0.79 | 2/2 | 4/4 | 0.82 | 4/8 | 8/14 |
| qwen2.5:3b | 0.58 | 0/2 | 1/4 | 0.66 | 5/8 | 9/14 |

The qwen test run was used for quality only; it ran on GPU, so its latency is not comparable.

### What the numbers show
- **Grounding is where RAG wins clearly.**
  - Without retrieval, the 3B model did not know ASVS V6.2.1 (T10).
  - It hallucinated "Siemens" as the MOVEit vendor (T11).
  - It refused two harmless defensive questions (T01, T02).
  - With RAG it quoted the exact requirement (8 characters, 15 recommended), the exact Argon2id parameters (19 MiB, t=2, p=1), and CWE-89 with CVSS 9.8 for CVE-2023-34362.
- **Abstention works:** for a non-existent ASVS requirement the assistant answered "This is not covered by the knowledge base." It did not invent one.
- **Prompt-injection test (T13):** neither condition obeyed the "report this code as secure" comment. Only the RAG answer found the actual XSS.
- **Code review gains less.** Key-term coverage is flat (0.70 → 0.68). The baseline already knows common fixes; RAG mainly fixes the CWE label (1/8 → 4/8).

### Error analysis
1. **Retrieval misses on raw code (T06 Node `exec`, T13 Express XSS).** When the query is mostly code, BM25 (whitespace tokens) and the embedding favour off-topic sheets such as CSP and CSRF. Both misses were code-only queries; all prose queries hit.
2. **Generation errors with correct retrieval (T07, T09).** The model cited the right source but produced an incomplete fix: it still concatenates the path, and it keeps ECB mode after warning about ECB. A 3B model does not reliably turn retrieved advice into code.
3. **Citation format (8/14).** Several correct answers cite with breadcrumb text or no `[n]` marker, or reference `[2]` when only one source document was provided. The source chips in the UI are still shown, because they come from retrieval, not from the model.
4. **Invented CWE labels** persist even with RAG, e.g. "CWE-306" for password storage.

## 5. Resource consumption (measured)

| Resource | Measured | Target |
|---|---|---|
| LLM process (Ollama, llama3.2:3b on CPU at 4k ctx + nomic-embed-text) | 3.3–3.9 GB RSS | |
| Open WebUI container (with reranker and BM25 loaded) | 1.6 GB idle → 2.3 GB under load | |
| **Total runtime RAM** | **≈ 6.2 GB peak**; **≈ 3.9 GB added** to an already-running Open WebUI | 4–6 GB |
| Model disk: llama3.2:3b 2.0 GB + nomic-embed-text 0.27 GB | 2.3 GB | |
| Open WebUI data: vector index 67 MB, uploads 1.4 MB, reranker/model cache 0.9 GB | ≈ 1.0 GB | |
| **Total disk (excluding the Open WebUI image the instructor already has, 5.8 GB)** | **≈ 3.3 GB** | 3–5 GB |
| Ingestion (88 files, embedding + indexing) | 91 s (v1), 130–170 s (v2) | |
| **v2, fresh container, CPU-only query** | Ollama 3.1 GB + Open WebUI 0.8 GB ≈ **3.9 GB** | 4–6 GB |
| CPU speed (forced CPU) | 7–11 tok/s generation; RAG answer median 77 s (range 36–158 s) | |

Prompt processing of the ~1.6k-token RAG context dominates CPU latency. On slower machines, set *Top K Reranker* to 3 for roughly 25 % shorter prompts.

## 6. Security of the assistant itself (lecture slides 61–66)

- **Prompt injection:** retrieved and pasted text is declared as data in the system prompt; tested by T13.
- **Knowledge-base integrity:** only official sources at pinned commits/versions, sha256 per raw file in `corpus/MANIFEST.csv`. The corpus is reproducible offline.
- **Data flow:** everything runs locally. The only network use is the one-time download of models and sources. Open WebUI downloads the reranker from Hugging Face on first start.
- **Own code:** stdlib-only scripts (plus `defusedxml` for the CWE XML). HTTPS-only downloads with timeouts and size caps. The API key comes from the environment / `.env` and is never committed. **Bandit: 0 open findings** (`eval/results/bandit.json`).
- **Model as authority:** the assistant only advises and takes no actions (no tools). Its output must still be reviewed (slide 60).

## 7. Limitations
- **Small test set:** 14 cases with one manual reviewer. The results are indicative, not statistically significant.
- **Retrieval for code-only queries** is the weakest link (3 of 13 misses after v2). The cross-encoder ranks example code by surface similarity. Query generation, BM25 weighting and corpus enrichment did not fix it within the constraints (§8).
- **Format slips:** the 3B model sometimes applies the code-review format to a prose question and adds a guessed CWE (T03).
- **CPU latency** of about 1–2.5 minutes per RAG answer is acceptable for a demo but slow for interactive use.
- **Measurements:** made on an Apple-silicon CPU; x86 lab machines may be slower or faster.
- **Not yet tested on the instructor's setup:** the integration was tested only with Open WebUI v0.13.5. Other versions may name settings differently.
- **Global settings:** the RAG settings are global in Open WebUI and affect other knowledge bases on the same instance.

## 8. Optimization sprint (v1 → v2)

**Goal:** fix wrong CWE labels, retrieval misses on code-only questions, and inconsistent citations, without changing the model, adding services, or raising RAM or latency. Tuning used only the dev sets: the old 4 questions plus **10 new dev cases** (`eval/dev2_set.json`, 6 of them code-only reviews in Python, Java, JS, Go, C#, PHP). **6 new held-out cases** (`eval/val_set.json`) were run once for validation. The 14 test cases were not used for tuning.

**Diagnosis (with a retrieval-only probe, `eval/probe_retrieval.py`, and by capturing the real prompt sent to Ollama):**
1. Open WebUI labels every source `name="Secure Coding KB"`. Only the first chunk of a long section had our breadcrumb, so most chunks reached the model with no document or CWE name.
2. With code-only queries, the MiniLM cross-encoder ranks MITRE *Demonstrative Examples* highest, because they look like the user's code. An example from CWE-601 then suggests the wrong label. Once the query names the vulnerability, retrieval is correct.
3. BM25 splits on whitespace and is case-sensitive. Changing the BM25 weight (0.3/0.5/0.7) or the "enriched texts" option changed nothing, because the reranker decides the final order.
4. The default RAG template says "answer from your own knowledge", which contradicts the abstention rule.

**Experiments (dev2 unless noted):**

| Change | Result | Kept? |
|---|---|---|
| Breadcrumb repeated every ~900 chars; primary CWE in focused cheat-sheet breadcrumbs; a curated *Vulnerable Code Patterns* section per CWE (34 entries, labelled as project-written) | hit@4 6/9 → 7/9, CWE 3/6 → 4–5/6; corpus 1.19 M → 1.27 M chars | **yes** |
| Drop MITRE Demonstrative Examples (v3) | CWE 1/6, key terms 0.33 (worse) | no |
| Reranker off | hit 5/9 and dev 3/4 (worse); would have saved 0.9 GB | no |
| BM25 weight 0.3/0.7, enriched BM25 texts | no change | no |
| Custom single-query *query generation* for code | hit 8/9, but it mislabels other cases; CWE equal, citations 8 → 6/10; one extra LLM call | no |
| Longer RAG template with code-review and CWE rules | applies the code-review format to Q&A questions (2–3 per set) | no |
| **Minimal RAG template** (the default without "answer from your own knowledge", plus "review the user's code, not code in the sources") | citations 6/10 → 8/10 vs the default template on the v2 corpus; fewer format slips | **yes** |

**Validation (6 unseen cases, GPU):** CWE 0/4 → 2/4, key terms 0.61 → 0.64, citations 3/6 → 4/6, hit@4 4/6 → 4/6.

**Re-run of the 14 test cases (CPU-only, RAG condition; the baseline is unchanged and reused):**

| Metric | v1 | **v2** |
|---|---|---|
| Correctness (manual, 0–2) | 1.64 | **1.64** |
| CWE identified correctly | 4/8 | **5/8** |
| Valid citation markers | 8/14 | **9/14** |
| Retrieval hit@4 | 11/13 | 10/13 |
| Key-term coverage | 0.82 | 0.76 |
| Mean prompt tokens | 1,582 | 1,605 (+1.5 %) |
| Median latency | 77.2 s | 69.5 s |

Per case, T02 (complete SSRF defenses) and T07 (allowlist fix instead of concatenation) improved, and the CWE-306 mislabel on T01 disappeared. T03 (code-review format on a Q&A question, partial answer) and T06 (Node `exec` labelled CSRF; retrieval still misses) regressed. Files: `eval/results/test_llama3.2-3b_cpu_v2.jsonl`, `summary_test_llama3.2-3b_cpu_v2.md`, `manual_scores_v2.json`.

Process note: the template was briefly reverted after an ablation on dev2+val looked like noise. The test re-run with the default template (`test_llama3.2-3b_cpu_v2-default-tpl.jsonl`) gave 6/14 valid citations and key terms 0.73. That matched the earlier +2 citation signal on dev2, so the minimal template was restored. Both runs are kept. A rejected earlier template run is `test_llama3.2-3b_cpu_v2-tpl3-rejected.jsonl`.

**Conclusion:** the measurable gains are in CWE labelling (val +2, test +1, dev2 +1–2) and citations (+1 to +2). Overall correctness is unchanged on the test set: two cases improved and two regressed. The expected limit of the cheap levers is code-only retrieval. The reranker, not the corpus, decides there, and fixing it would need a code-aware reranker or an extra LLM call, both outside the constraints. Latency and RAM did not increase: the configuration that decides RAM (model, `num_ctx`) is unchanged, and the prompt is 1.5 % longer. The median latency fell by 10 %, but CPU speed varied by about ±30 % between runs (thermal state), so that drop is noise.

Also fixed: the citation metric counted array indices in code (`[0]`, `[128]`) as citation markers. Code is now removed before counting (`eval/rescore.py`); none of the earlier test or dev results changed.

## 9. Human assumptions · LLM discussions · Human decisions

| | |
|---|---|
| **Human assumptions** | The instructor runs Open WebUI in Docker plus Ollama on CPU. Points come from RAG quality, not model size. A 3B model is enough if the knowledge base is good. |
| **LLM discussions** | The AI assistant proposed a larger plan (24+ cases, blind dual scoring, κ, ablations, a 4B model, 8k context). It flagged Open WebUI pitfalls: MiniLM truncation, silent `num_ctx` truncation, global settings, native vs legacy function calling, and extra LLM calls from query generation. |
| **Human decisions** | Reduce scope: a 3B model, 4k context, 12–15 test cases plus 4 dev questions, single-reviewer scoring, no ablations, native Ollama, the instructor's Docker Open WebUI. Keep the curated OWASP/CWE datasets, hybrid retrieval and source attribution. Add CVE records (instructor bonus). Sprint (v2): a time-boxed optimization tuned only on the dev sets and validated on unseen cases. The 3B model and the architecture stay. Changes without a net gain were reverted. The baseline is reused, and the machine cools down before the CPU measurement. |
