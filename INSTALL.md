# Installation and Integration (CPU-only)

This guide adds the **Secure Coding Assistant** to an existing **Open WebUI (Docker) + Ollama** setup. It takes about 10 minutes plus model downloads (about 2.3 GB).

Tested with Open WebUI **v0.13.5** (Docker) and Ollama **0.40.19** (native).

**CPU-only by default.** The setup pins both the LLM and the embedding model to the CPU (`num_gpu 0`), even on a machine with a GPU or Apple silicon. See [GPU acceleration](#gpu-acceleration-optional) to opt in.

## 1. Pull the models (Ollama)

```bash
ollama pull llama3.2:3b         # LLM, 2.0 GB, Q4_K_M
ollama pull nomic-embed-text    # embeddings, 274 MB
```
If Ollama itself runs in Docker, use `docker exec -it ollama ollama pull …`.

## 2a. Automatic setup (recommended, Python 3.10+, no extra packages)

1. In Open WebUI, create an API key under **Settings → Account → API Keys**. If the API Keys section is missing, an admin enables it in **Admin Panel → Settings → General → Enable API Keys**.
2. Run:
```bash
export OPENWEBUI_URL=http://localhost:3000        # your Open WebUI address
export OPENWEBUI_API_KEY=sk-...                   # key from step 1
python3 scripts/load_knowledge.py --apply-settings --base-model llama3.2:3b \
        --ollama-url http://host.docker.internal:11434
```
`--ollama-url` is the Ollama address **as seen from the Open WebUI container**. Use the same URL that appears in *Admin Panel → Settings → Connections*.

The script:
1. applies the RAG settings from `openwebui/rag_settings.json` and creates `nomic-embed-text-cpu` in Ollama (a CPU-only alias of `nomic-embed-text`; same weights, no extra download or disk)
2. creates the Knowledge base **"Secure Coding KB"** and uploads the 88 files in `corpus/processed/` (about 2–3 min)
3. installs the **Security Triage** filter (`openwebui/triage_filter.py`), the agentic pre-check for code reviews: an offline static scan plus one LLM call that names the likely vulnerability class and CWE, so retrieval finds the right sources. It is attached to the model below. Leave it out with `--no-triage`.
4. creates the model **"Secure Coding Assistant"** (CPU-only: `num_gpu 0`)

It is safe to re-run: files already present are skipped. After a corpus change, delete the knowledge base (or use a new `--kb-name`) and re-run, so changed files are re-indexed.

> ⚠ `--apply-settings` changes **global** Open WebUI settings: embedding model, chunking, hybrid search, the RAG template, and query generation. Changing the embedding model requires re-indexing any other knowledge bases. Leave out the flag and use step 2b.2 if that is a problem.

## 2b. Manual setup (no script)

0. Create the CPU-only embedding alias (prefix with `docker exec -i ollama` and use `-f -  < openwebui/Modelfile.embed-cpu` if Ollama runs in Docker):
   ```bash
   ollama create nomic-embed-text-cpu -f openwebui/Modelfile.embed-cpu
   ```
1. **Admin Panel → Settings → Documents**
   - Embedding Model Engine: **Ollama**, Model: `nomic-embed-text-cpu`
   - Query prefix `search_query: `, content prefix `search_document: ` (if the fields exist)
   - Hybrid Search **on**; Reranking Model `cross-encoder/ms-marco-MiniLM-L-6-v2`
   - Top K **10**, Top K Reranker **4**, Relevance Threshold **0**, BM25 weight **0.5**
   - Markdown Header Text Splitter **on**; Chunk Size **1500**, Chunk Overlap **200**
   - Full Context Mode **off**
   - **RAG Template:** replace it with the contents of `openwebui/rag_template.md` (same as the default, but without "answer from your own knowledge"; gave more valid citations on the dev set)
2. **Admin Panel → Settings → Interface:** turn **off** Retrieval Query Generation, Follow-up Generation, Tags Generation and Autocomplete. Each is an extra LLM call, which is slow on a CPU.
3. **Workspace → Knowledge → +:** name it `Secure Coding KB` and upload the folder `corpus/processed/` (88 `.md` files).
4. **Admin Panel → Functions → +:** paste `openwebui/triage_filter.py`, save, and switch it on. In its Valves, set `model` to your base model.
5. **Workspace → Models → +:**
   - Name `Secure Coding Assistant`, base model `llama3.2:3b`
   - System Prompt: paste `openwebui/system_prompt.md`
   - Knowledge: select `Secure Coding KB`
   - Filters: tick **Security Triage (pre-check)**
   - Advanced Params:
     - Temperature **0.1**, Seed **42**, Context Length (num_ctx) **4096**, Max Tokens **700**
     - **num_gpu (Ollama): 0** (CPU-only)
     - **Function Calling: Legacy** (click the toggle until it shows *Legacy*)

> **Why Legacy?** In Open WebUI 0.13 the default (*Native*) gives the model a knowledge-search *tool* instead of injecting the retrieved text. 3B models use tools unreliably; *Legacy* always injects the top-4 chunks.

## 3. Use it

Pick **Secure Coding Assistant** in the model menu. Paste code or ask a question. Answers cite sources as `[1]`, `[2]`, and the source chips show the exact cheat sheet, CWE, ASVS or CVE file.

To compare against the plain model, select two models in one chat (**+** next to the model name): `llama3.2:3b` and `Secure Coding Assistant`.

Example prompts:
- `What Argon2id parameters does OWASP recommend for password storage?`
- `Review this code: cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")`
- `Which CWE and CVSS score does CVE-2023-34362 (MOVEit) have?`

### Quick usage checklist

- Select Secure Coding Assistant before sending a prompt.
- Include relevant code and enough surrounding context for reviews.
- Verify suggested fixes and check numbered citations.
- Confirm Secure Coding KB is attached if citations are missing.

## 4. Fresh install (only if no Open WebUI/Ollama exists)

```bash
# Ollama (native): https://ollama.com/download, or on macOS: brew install ollama
ollama serve &
docker run -d --name open-webui -p 127.0.0.1:3000:8080 \
  --add-host=host.docker.internal:host-gateway \
  -e OLLAMA_BASE_URL=http://host.docker.internal:11434 \
  -v open-webui:/app/backend/data ghcr.io/open-webui/open-webui:v0.13.5
```
Open http://localhost:3000, create the admin account, then continue with step 1 and step 2a.

On Linux, if Ollama listens only on 127.0.0.1, start it with `OLLAMA_HOST=0.0.0.0` or run the container with `--network host`.

## 5. Re-building the corpus (optional)

The processed corpus is shipped in `corpus/processed/`. To regenerate it from the pinned upstream versions:
```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python scripts/build_corpus.py            # downloads ~40 MB, writes corpus/
.venv/bin/python scripts/build_corpus.py --offline  # rebuild from cache, byte-identical
```

## 6. Re-running the evaluation (optional)

```bash
python3 scripts/load_knowledge.py --skip-ingest --with-baseline --base-model llama3.2:3b   # adds baseline preset
python3 eval/run_eval.py --set test --base-model llama3.2:3b
python3 eval/summarize.py eval/results/<file>.jsonl
python3 eval/probe_retrieval.py --set dev2      # retrieval only (no LLM): hit@4 per case
```
Sets: `test` (14 frozen cases), `dev` + `dev2` (14 tuning cases), `val` (6 held-out cases). `--conds rag` skips the baseline.
The presets are CPU-only (`num_gpu 0`), so the latency numbers are CPU numbers on any machine.

## GPU acceleration (optional)

GPU is used only after an explicit change. Re-run the setup with `--gpu`:
```bash
python3 scripts/load_knowledge.py --apply-settings --skip-ingest --gpu --base-model llama3.2:3b \
        --ollama-url http://host.docker.internal:11434
```
This removes `num_gpu 0` from the model preset and switches the embedding model to plain `nomic-embed-text` (same weights, so no re-indexing). Run it again without `--gpu` to return to CPU-only. Check with `ollama ps`: the PROCESSOR column shows `100% CPU` or `100% GPU`.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `Model not found` right after creating the model | Reload the Open WebUI page (refreshes the model cache) |
| Answers ignore the knowledge base | Function Calling must be **Legacy**, and the Knowledge base must be attached to the model |
| Upload fails with an embedding error | Open WebUI cannot reach Ollama: check `--ollama-url` / Connections, and that `nomic-embed-text` is pulled and `nomic-embed-text-cpu` exists (`ollama list`) |
| Very slow first answer | The first request loads the model (about 5–30 s). Later answers are faster. |
