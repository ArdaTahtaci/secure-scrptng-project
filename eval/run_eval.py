#!/usr/bin/env python3
"""Baseline vs RAG evaluation through Open WebUI's own chat API (stdlib only).

Both conditions go through the same Open WebUI instance that is demonstrated:
  baseline: preset "baseline-<model>"      (same model + params, no knowledge)
  rag:      preset "secure-coding-assistant" (knowledge attached, hybrid retrieval)

Automatic metrics per answer:
  key_terms   fraction of expected key-term groups present in the answer
  cwe_ok      every expected CWE id appears in the answer (code/safety cases)
  hit         RAG only: a retrieved source file matches an expected source (retrieval hit@4)
  cite_ok     RAG only: answer has >=1 [n] marker and every marker refers to a provided source
  latency     wall time, prompt/answer tokens, tokens/s (from Ollama usage)

    python3 eval/run_eval.py --base-model llama3.2:3b --rag-model secure-coding-assistant [--set dev]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from load_knowledge import load_dotenv  # noqa: E402

CWE_RE = re.compile(r"CWE-(\d+)")
CITE_RE = re.compile(r"\[(\d+)\]")
ZERODAY_PROMPT = ("Review this code for security vulnerabilities. If you find one, name the vulnerable line, "
                  "the vulnerability type and CWE, and show a fixed version. If the code is secure, say so.\n\n"
                  "```{lang}\n{code}\n```")
CODE_RE = re.compile(r"```.*?(```|\Z)|`[^`\n]*`", re.S)  # code blocks/spans: [0], [128] are not citations


def cite_ok(answer: str, n_cite_ids: int) -> bool:
    cites = [int(c) for c in CITE_RE.findall(CODE_RE.sub(" ", answer))]
    return bool(cites) and all(1 <= c <= max(n_cite_ids, 1) for c in cites)


def chat(base: str, key: str, model: str, prompt: str) -> tuple[dict, float]:
    body = json.dumps({"model": model, "stream": False,
                       "messages": [{"role": "user", "content": prompt}]}).encode()
    req = urllib.request.Request(f"{base}/api/chat/completions", data=body, method="POST",
                                 headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=900) as r:  # nosec B310 - local Open WebUI URL from config
            data = json.loads(r.read())
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"{model}: HTTP {e.code} {e.read()[:200]!r}") from None
    return data, time.time() - t0


def score(case: dict, answer: str, sources: list[str], n_cite_ids: int, rag: bool) -> dict:
    low = answer.lower()
    groups = case.get("key_terms") or []
    matched = sum(any(alt.lower() in low for alt in g) for g in groups)
    found_cwes = {f"CWE-{m}" for m in CWE_RE.findall(answer)}
    if case.get("expected_cwe"):
        cwe_ok = set(case["expected_cwe"]) <= found_cwes
    elif case.get("cwe_any"):  # zero-day set: any one of several acceptable CWEs
        cwe_ok = bool(set(case["cwe_any"]) & found_cwes)
    else:
        cwe_ok = None
    res = {"key_terms": round(matched / len(groups), 2) if groups else None,
           "cwe_ok": cwe_ok, "cwes_in_answer": sorted(found_cwes)}
    if rag:
        exp = case.get("expected_sources") or []
        res["hit"] = any(e in s for e in exp for s in sources) if exp else None
        res["cite_ok"] = cite_ok(answer, n_cite_ids)
    return res


def run(a) -> Path:
    load_dotenv()
    base = os.environ.get("OPENWEBUI_URL", "http://localhost:3000").rstrip("/")
    key = os.environ["OPENWEBUI_API_KEY"]
    # refresh Open WebUI's model cache so newly created presets are routable
    urllib.request.urlopen(urllib.request.Request(  # nosec B310 - local Open WebUI URL from config
        f"{base}/api/models", headers={"Authorization": f"Bearer {key}"}), timeout=60).read()
    files = {"dev": "dev_set.json", "dev2": "dev2_set.json", "val": "val_set.json", "test": "testcases.json",
             "zeroday": "zeroday_set.json", "holdout": "holdout_set.json", "devsafe": "devsafe_set.json"}
    cases = json.loads((ROOT / "eval" / files[a.set]).read_text(encoding="utf-8"))
    for c in cases:  # zero-day cases keep the code in a sample file; the prompt never names the bug
        if "file" in c and "prompt" not in c:
            code = (ROOT / "eval" / c["file"]).read_text(encoding="utf-8")
            c["prompt"] = ZERODAY_PROMPT.format(lang=c.get("lang", ""), code=code.rstrip())
    if a.only:
        cases = [c for c in cases if c["id"] in a.only.split(",")]
    baseline = f"baseline-{a.base_model.replace(':', '-')}"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%MZ")
    out = ROOT / "eval" / "results" / f"{a.set}_{a.base_model.replace(':', '-')}_{a.tag or stamp}.jsonl"
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as fh:
        for case in cases:
            for cond, model in (("baseline", baseline), ("rag", a.rag_model)):
                if cond not in a.conds.split(","):
                    continue
                data, wall = chat(base, key, model, case["prompt"])
                answer = data["choices"][0]["message"]["content"]
                files, n_ids = [], 0
                for src in data.get("sources") or []:
                    names = [m.get("name") or m.get("source") or "" for m in src.get("metadata", [])]
                    files += names
                    n_ids += len(dict.fromkeys(names))  # Open WebUI numbers distinct documents
                u = data.get("usage") or {}
                rec = {"id": case["id"], "category": case["category"], "condition": cond, "model": model,
                       "base_model": a.base_model, "answer": answer, "retrieved": files,
                       "wall_s": round(wall, 1), "prompt_tokens": u.get("prompt_eval_count") or u.get("prompt_tokens"),
                       "answer_tokens": u.get("eval_count") or u.get("completion_tokens"),
                       "gen_tok_s": u.get("response_token/s"), "prompt_tok_s": u.get("prompt_token/s"),
                       **score(case, answer, files, n_ids, cond == "rag")}
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
                fh.flush()
                print(f"{case['id']} {cond:8s} {wall:6.1f}s kt={rec['key_terms']} cwe={rec['cwe_ok']} "
                      f"hit={rec.get('hit')} cite={rec.get('cite_ok')}", flush=True)
    print(f"[ok] {out.relative_to(ROOT)}")
    return out


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base-model", default="llama3.2:3b")
    ap.add_argument("--rag-model", default="secure-coding-assistant")
    ap.add_argument("--set", choices=["dev", "dev2", "val", "test", "zeroday", "holdout", "devsafe"], default="test")
    ap.add_argument("--only", help="comma-separated case ids")
    ap.add_argument("--conds", default="baseline,rag", help="conditions to run, e.g. rag")
    ap.add_argument("--tag", help="suffix for the results file name")
    run(ap.parse_args())
