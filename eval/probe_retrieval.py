#!/usr/bin/env python3
"""Retrieval-only check (no LLM): hit@4 and rank of the first expected source.

Calls Open WebUI's /api/v1/retrieval/query/collection with the same hybrid pipeline
the chat uses. Overrides (k, bm25 weight, enriched texts) are per request, so the
global settings are not changed.

    python3 eval/probe_retrieval.py --set dev2 [--bm25 0.5] [--enriched] [-v]
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from load_knowledge import load_dotenv  # noqa: E402

SETS = {"dev": "dev_set.json", "dev2": "dev2_set.json", "val": "val_set.json", "test": "testcases.json"}


def post(base: str, key: str, path: str, body: dict) -> dict:
    req = urllib.request.Request(f"{base}{path}", data=json.dumps(body).encode(), method="POST",
                                 headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=300) as r:  # nosec B310 - local Open WebUI URL from config
        return json.loads(r.read())


def get(base: str, key: str, path: str) -> dict:
    req = urllib.request.Request(f"{base}{path}", headers={"Authorization": f"Bearer {key}"})
    with urllib.request.urlopen(req, timeout=60) as r:  # nosec B310 - local Open WebUI URL from config
        return json.loads(r.read())


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--set", choices=SETS, default="dev2")
    ap.add_argument("--kb", default="Secure Coding KB", help="knowledge base name")
    ap.add_argument("--k", type=int, default=10)
    ap.add_argument("--top", type=int, default=4)
    ap.add_argument("--bm25", type=float)
    ap.add_argument("--enriched", action="store_true")
    ap.add_argument("-v", action="store_true", help="print top files per case")
    a = ap.parse_args()
    load_dotenv()
    base = os.environ.get("OPENWEBUI_URL", "http://localhost:3000").rstrip("/")
    key = os.environ["OPENWEBUI_API_KEY"]
    kbs = get(base, key, "/api/v1/knowledge/")
    kb = next(k for k in kbs.get("items", kbs) if k["name"] == a.kb)
    cases = [c for c in json.loads((ROOT / "eval" / SETS[a.set]).read_text()) if c.get("expected_sources")]
    hits, mrr = 0, 0.0
    for c in cases:
        body = {"collection_names": [kb["id"]], "query": c["prompt"], "k": a.k, "k_reranker": a.k}
        if a.bm25 is not None:
            body["hybrid_bm25_weight"] = a.bm25
        if a.enriched:
            body["enable_enriched_texts"] = True
        res = post(base, key, "/api/v1/retrieval/query/collection", body)
        names = [m.get("name") or m.get("source") or "" for m in res["metadatas"][0]]
        rank = next((i + 1 for i, n in enumerate(names) if any(e in n for e in c["expected_sources"])), None)
        hit = rank is not None and rank <= a.top
        hits += hit
        mrr += 1 / rank if rank else 0
        print(f"{c['id']:4s} {c['category']:10s} {'HIT ' if hit else 'miss'} rank={rank}")
        if a.v:
            for n in names[:a.top]:
                print("        ", n)
    print(f"hit@{a.top} {hits}/{len(cases)}  MRR@{a.k} {mrr / len(cases):.2f}")


if __name__ == "__main__":
    main()
