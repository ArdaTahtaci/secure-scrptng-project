# Secure Coding Assistant: RAG Package

CENG472 Secure Coding · Group TODO · Arda Tahtacı, Mehmet Akif Türk, Mehmet Safa Uludoğan

This package adds a secure-coding knowledge base and assistant to an **existing Open WebUI + Ollama** installation. It runs CPU-only. Source code, evaluation and report: https://github.com/ArdaTahtaci/secure-scrptng-project

## Contents

| Path | What it is |
|---|---|
| `corpus/processed/` | Knowledge base: 88 Markdown files (26 OWASP Cheat Sheets, 13 ASVS 5.0 chapters, 34 CWE, 15 CVE) |
| `corpus/NOTICE.md`, `corpus/MANIFEST.csv` | Licenses, attributions, pinned versions and sha256 hashes |
| `openwebui/` | System prompt, RAG template, RAG settings, pre-check filter, CPU-only embedding Modelfile |
| `scripts/load_knowledge.py` | Setup script (Python 3.10+, standard library only) |
| `LICENSE` | MIT for the project's code; the corpus keeps its own licenses |

## Requirements

- Open WebUI (tested with **v0.13.5**) and Ollama (tested with **0.40.19**)
- An Open WebUI **admin** account, which is needed for the global RAG settings and the filter
- About 2.3 GB of disk for the models and 4–6 GB of RAM
- Python 3.10+ on the machine that runs the setup script

## 1. Pull the models

```bash
ollama pull llama3.2:3b         # LLM, 2.0 GB
ollama pull nomic-embed-text    # embeddings, 274 MB
```
If Ollama runs in Docker, run the same commands with `docker exec -it ollama` in front.

## 2. Configure (automatic)

1. In Open WebUI, create an API key under **Settings → Account → API Keys**. If the section is missing, enable it under **Admin Panel → Settings → General → Enable API Keys**.
2. From the unzipped folder, run:
```bash
export OPENWEBUI_URL=http://localhost:3000
export OPENWEBUI_API_KEY=sk-...
python3 scripts/load_knowledge.py --apply-settings --base-model llama3.2:3b \
        --ollama-url http://host.docker.internal:11434
```
`--ollama-url` is the Ollama address **as seen from the Open WebUI container**. Use the URL shown under *Admin Panel → Settings → Connections*. If both run in Docker, this is for example `http://ollama:11434`.

The script:
- applies the RAG settings
- creates the CPU-only embedding alias `nomic-embed-text-cpu`
- uploads the knowledge base **"Secure Coding KB"** (88 files, about 3–15 minutes on a CPU)
- installs the *Security Triage* pre-check filter
- creates the model **"Secure Coding Assistant"**

It is safe to run again; files that are already uploaded are skipped.

**Options:**
- `--no-triage`: do not install the pre-check filter. The filter is Python code that runs inside Open WebUI.
- `--gpu`: allow GPU acceleration. CPU-only is the default.

> ⚠ `--apply-settings` changes **global** Open WebUI settings: embedding model, chunking, hybrid search, RAG template and background tasks. Other knowledge bases on the same instance must be re-indexed after the embedding change. Leave out the flag and set the values by hand if that is a problem.

### Manual alternative

1. **Admin Panel → Settings → Documents:** apply the values from `openwebui/rag_settings.json`:
   - Embedding: Ollama with `nomic-embed-text-cpu`. Create it first with `ollama create nomic-embed-text-cpu -f openwebui/Modelfile.embed-cpu`.
   - Hybrid search on, reranker `cross-encoder/ms-marco-MiniLM-L-6-v2`
   - Top K 10, Top K Reranker 4
   - Chunk size 1500, overlap 200, Markdown header splitter on
   - RAG Template: the contents of `openwebui/rag_template.md`
2. **Admin Panel → Settings → Interface:** turn off Retrieval Query Generation, Follow-up Generation, Tags Generation and Autocomplete.
3. **Workspace → Knowledge → +:** name it `Secure Coding KB` and upload `corpus/processed/`.
4. *(Optional)* **Admin Panel → Functions → +:** paste `openwebui/triage_filter.py`, save and enable it. In its Valves, set `model` to `llama3.2:3b`.
5. **Workspace → Models → +:**
   - Base model `llama3.2:3b`
   - System prompt from `openwebui/system_prompt.md`
   - Knowledge: `Secure Coding KB`
   - Filter: Security Triage
   - Advanced params: temperature 0.1, seed 42, num_ctx 4096, max tokens 700, num_gpu 0, **Function Calling: Legacy**

## 3. Use

Select **Secure Coding Assistant** in the model menu. Answers cite sources as `[1]`, `[2]`, and the source chips show the cheat sheet, ASVS chapter, CWE or CVE that was used. On a CPU an answer takes about 1–2 minutes.

Example prompts:
- `What Argon2id parameters does OWASP recommend for password storage?` → 19 MiB, 2 iterations, parallelism 1
- `Review this code: cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")` → SQL injection (CWE-89) with a parameterized fix
- `Which CWE and CVSS score does CVE-2023-34362 (MOVEit) have?` → CWE-89, CVSS 9.8
- `What exactly does OWASP ASVS 5.0 requirement V7.8.2 require for session handling?` → "This is not covered by the knowledge base." (the requirement does not exist)

To check CPU-only mode: after a question, `ollama ps` shows `100% CPU`.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `Model not found` right after setup | Reload the Open WebUI page |
| Answers ignore the knowledge base | Function Calling must be **Legacy**, and the knowledge base must be attached to the model |
| Upload fails with an embedding error | Open WebUI cannot reach Ollama: check `--ollama-url`, and check that `nomic-embed-text-cpu` exists (`ollama list`) |
| `[triage] WARNING: filter not installed` | The API key is not an admin's. The assistant works without the filter, or install it by hand (manual step 4). |
