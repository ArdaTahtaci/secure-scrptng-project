#!/usr/bin/env python3
"""Load the curated corpus into Open WebUI and create the "Secure Coding Assistant" model.

Stdlib only. Talks to Open WebUI's REST API with an API key
(Open WebUI: Settings > Account > API Keys).

    export OPENWEBUI_URL=http://localhost:3000
    export OPENWEBUI_API_KEY=sk-...
    python3 scripts/load_knowledge.py --base-model llama3.2:3b [--apply-settings]

--apply-settings (admin only) writes the embedding/retrieval settings from
openwebui/rag_settings.json. These settings are GLOBAL in Open WebUI; skip the flag
to set them manually instead (see INSTALL.md).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CORPUS = ROOT / "corpus" / "processed"
SETTINGS = json.loads((ROOT / "openwebui" / "rag_settings.json").read_text(encoding="utf-8"))
SYSTEM_PROMPT = (ROOT / "openwebui" / "system_prompt.md").read_text(encoding="utf-8").strip()
BASELINE_PROMPT = (ROOT / "openwebui" / "baseline_prompt.md").read_text(encoding="utf-8").strip()
TIMEOUT = 300


def load_dotenv() -> None:
    """Read KEY=VALUE lines from .env without overriding real environment variables."""
    env = ROOT / ".env"
    if env.is_file():
        for line in env.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip())


class Api:
    def __init__(self, base: str, key: str):
        if not base.startswith(("http://", "https://")):
            raise SystemExit("OPENWEBUI_URL must start with http:// or https://")
        self.base, self.key = base.rstrip("/"), key

    def request(self, method: str, path: str, body: dict | None = None,
                data: bytes | None = None, ctype: str = "application/json"):
        if body is not None:
            data = json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers={"Authorization": f"Bearer {self.key}", "Content-Type": ctype})
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT) as r:  # nosec B310 - URL scheme validated above
                raw = r.read()
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"{method} {path} -> HTTP {e.code}: {e.read()[:300]!r}") from None
        return json.loads(raw) if raw else None

    def upload(self, path: Path) -> dict:
        boundary = uuid.uuid4().hex
        payload = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{path.name}\"\r\n"
                   f"Content-Type: text/markdown\r\n\r\n").encode() + path.read_bytes() + f"\r\n--{boundary}--\r\n".encode()
        return self.request("POST", "/api/v1/files/?process=true&process_in_background=false",
                            data=payload, ctype=f"multipart/form-data; boundary={boundary}")


def apply_settings(api: Api, ollama_url: str, gpu: bool) -> None:
    emb = dict(SETTINGS["embedding"], ollama_config={"url": ollama_url, "key": ""})
    base = SETTINGS["embedding_base_model"]
    if gpu:
        emb["RAG_EMBEDDING_MODEL"] = base
    else:  # CPU-only alias: same weights plus "PARAMETER num_gpu 0" (see openwebui/Modelfile.embed-cpu)
        try:
            api.request("POST", "/ollama/api/create", {"model": emb["RAG_EMBEDDING_MODEL"], "from": base,
                                                       "parameters": {"num_gpu": 0}, "stream": False})
        except RuntimeError as e:
            raise SystemExit(f"Could not create the CPU-only embedding model ({e}).\n"
                             f"Run 'ollama pull {base}' and then "
                             f"'ollama create {emb['RAG_EMBEDDING_MODEL']} -f openwebui/Modelfile.embed-cpu', "
                             "and re-run this script.") from None
    api.request("POST", "/api/v1/retrieval/embedding/update", emb)
    retrieval = dict(SETTINGS["retrieval"])
    tpl = ROOT / "openwebui" / "rag_template.md"
    if tpl.exists():  # default template minus "answer from your own knowledge"; better citations on dev
        retrieval["RAG_TEMPLATE"] = tpl.read_text(encoding="utf-8")
    api.request("POST", "/api/v1/retrieval/config/update", retrieval)
    # fewer background LLM calls: important for CPU-only latency
    tasks = api.request("GET", "/api/v1/tasks/config")
    api.request("POST", "/api/v1/tasks/config/update", dict(tasks, **SETTINGS["tasks"]))
    print(f"[settings] embedding={emb['RAG_EMBEDDING_MODEL']} via {ollama_url}; retrieval settings applied")


def get_or_create_knowledge(api: Api, name: str) -> dict:
    res = api.request("GET", "/api/v1/knowledge/")
    items = res.get("items", res) if isinstance(res, dict) else res
    for kb in items or []:
        if kb.get("name") == name:
            print(f"[kb] reusing '{name}' ({kb['id']})")
            return kb
    kb = api.request("POST", "/api/v1/knowledge/create",
                     {"name": name, "description": "OWASP Cheat Sheets, OWASP ASVS 5.0, MITRE CWE, CVE (curated)"})
    print(f"[kb] created '{name}' ({kb['id']})")
    return kb


def existing_filenames(api: Api, kb_id: str) -> set[str]:
    names, page = set(), 1
    while True:
        res = api.request("GET", f"/api/v1/knowledge/{kb_id}/files?page={page}")
        items = res.get("items", []) if isinstance(res, dict) else (res or [])
        names |= {f.get("filename") or f.get("meta", {}).get("name") for f in items}
        if not items or len(names) >= (res.get("total", 0) if isinstance(res, dict) else 0):
            return names
        page += 1


def ingest(api: Api, kb_id: str) -> None:
    files = sorted(p for p in CORPUS.rglob("*.md") if p.is_file())
    have = existing_filenames(api, kb_id)
    todo = [p for p in files if p.name not in have]
    print(f"[ingest] {len(files)} corpus files, {len(have)} already in KB, {len(todo)} to upload")
    t0 = time.time()
    for i, path in enumerate(todo, 1):
        f = api.upload(path)
        api.request("POST", f"/api/v1/knowledge/{kb_id}/file/add", {"file_id": f["id"]})
        print(f"  [{i}/{len(todo)}] {path.relative_to(CORPUS)}")
    print(f"[ingest] done in {time.time() - t0:.0f}s")


def upsert_model(api: Api, form: dict) -> None:
    try:
        api.request("POST", "/api/v1/models/create", form)
        print(f"[model] created '{form['name']}' ({form['id']}) on {form['base_model_id']}")
    except RuntimeError:  # already exists -> update in place
        api.request("POST", f"/api/v1/models/model/update?id={form['id']}", form)
        print(f"[model] updated '{form['name']}' ({form['id']}) on {form['base_model_id']}")


TRIAGE_ID = "security_triage"


def install_triage(api: Api, base_model: str, gpu: bool) -> str:
    """Install/refresh the agentic pre-check filter (openwebui/triage_filter.py) and return its id."""
    content = (ROOT / "openwebui" / "triage_filter.py").read_text(encoding="utf-8")
    form = {"id": TRIAGE_ID, "name": "Security Triage (pre-check)", "content": content,
            "meta": {"description": "Offline static scan + LLM pre-check that steers retrieval for code reviews."}}
    try:
        api.request("POST", "/api/v1/functions/create", form)
        print(f"[triage] installed filter '{TRIAGE_ID}'")
    except RuntimeError:  # already exists -> update the code in place
        api.request("POST", f"/api/v1/functions/id/{TRIAGE_ID}/update", form)
        print(f"[triage] updated filter '{TRIAGE_ID}'")
    fn = api.request("GET", f"/api/v1/functions/id/{TRIAGE_ID}")
    if not fn.get("is_active"):
        api.request("POST", f"/api/v1/functions/id/{TRIAGE_ID}/toggle")
    api.request("POST", f"/api/v1/functions/id/{TRIAGE_ID}/valves/update",
                {"enabled": True, "model": base_model, "cpu_only": not gpu, "ollama_url": "", "timeout_s": 300})
    return TRIAGE_ID


def create_models(api: Api, kb: dict, base_model: str, model_id: str, baseline: bool, gpu: bool,
                  filter_ids: list[str] | None = None) -> None:
    m = SETTINGS["model"]
    # CPU-only by default ("num_gpu": 0 in rag_settings.json); --gpu lets Ollama decide
    params = {k: v for k, v in m["params"].items() if not (gpu and k == "num_gpu")}
    upsert_model(api, {
        "id": model_id, "base_model_id": base_model,
        "name": m["name"] if model_id == m["id"] else f"{m['name']} ({base_model})",
        "meta": {"description": f"{m['description']} Base model: {base_model}.",
                 "knowledge": [{"id": kb["id"], "name": kb["name"], "type": "collection"}],
                 "capabilities": {"citations": True},
                 "filterIds": filter_ids or []},
        "params": dict(params, system=SYSTEM_PROMPT),
    })
    if baseline:  # evaluation only: same model and parameters, no knowledge, no source rules
        upsert_model(api, {
            "id": f"baseline-{base_model.replace(':', '-')}", "base_model_id": base_model,
            "name": f"Baseline ({base_model}, no RAG)",
            "meta": {"description": "Evaluation baseline without retrieval."},
            "params": dict(params, system=BASELINE_PROMPT),
        })


def main() -> int:
    load_dotenv()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base-model", default="llama3.2:3b")
    ap.add_argument("--apply-settings", action="store_true", help="write global RAG settings (admin)")
    ap.add_argument("--ollama-url", default="http://host.docker.internal:11434",
                    help="Ollama URL as seen from the Open WebUI server (used with --apply-settings)")
    ap.add_argument("--skip-ingest", action="store_true")
    ap.add_argument("--kb-name", default=SETTINGS["knowledge_name"], help="knowledge base name")
    ap.add_argument("--model-id", default=SETTINGS["model"]["id"], help="id of the RAG model preset to create")
    ap.add_argument("--with-baseline", action="store_true", help="also create a no-RAG baseline preset (evaluation)")
    ap.add_argument("--no-triage", action="store_true",
                    help="do not attach the agentic pre-check filter (openwebui/triage_filter.py) to the model")
    ap.add_argument("--gpu", action="store_true",
                    help="allow GPU acceleration (default: CPU-only, num_gpu=0 for the LLM and the embedding model)")
    a = ap.parse_args()

    key = os.environ.get("OPENWEBUI_API_KEY")
    if not key:
        print("Set OPENWEBUI_API_KEY (Open WebUI > Settings > Account > API Keys).", file=sys.stderr)
        return 2
    api = Api(os.environ.get("OPENWEBUI_URL", "http://localhost:3000"), key)

    if a.apply_settings:
        apply_settings(api, a.ollama_url, a.gpu)
    kb = get_or_create_knowledge(api, a.kb_name)
    if not a.skip_ingest:
        ingest(api, kb["id"])
    filter_ids = []
    if not a.no_triage:
        try:
            filter_ids = [install_triage(api, a.base_model, a.gpu)]
        except RuntimeError as e:  # e.g. API key is not an admin's: the assistant still works without it
            print(f"[triage] WARNING: filter not installed ({e}). Continuing without the pre-check; "
                  "an admin can add it by hand (INSTALL.md, step 2b.4).", file=sys.stderr)
    create_models(api, kb, a.base_model, a.model_id, a.with_baseline, a.gpu, filter_ids)
    print(f"[ok] Select '{SETTINGS['model']['name']}' in the Open WebUI model menu.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
