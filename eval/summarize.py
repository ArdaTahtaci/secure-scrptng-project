#!/usr/bin/env python3
"""Summarize a run_eval.py JSONL file into Markdown tables (stdlib only).

    python3 eval/summarize.py eval/results/test_llama3.2-3b_cpu.jsonl [--manual eval/results/manual_scores.json]

--manual: optional JSON {"T01": {"baseline": 2, "rag": 1}, ...} with 0/1/2 correctness
scores from a human review of the answers; added as a "Correctness (manual)" row.
"""
from __future__ import annotations

import argparse
import json
import statistics as st
from collections import defaultdict
from pathlib import Path


def mean(xs):
    xs = [float(x) for x in xs if x is not None]
    return round(sum(xs) / len(xs), 2) if xs else None


def rate(xs):
    xs = [x for x in xs if x is not None]
    return f"{sum(xs)}/{len(xs)}" if xs else "–"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("jsonl")
    ap.add_argument("--manual")
    a = ap.parse_args()
    rows = [json.loads(line) for line in Path(a.jsonl).read_text(encoding="utf-8").splitlines() if line.strip()]
    manual = json.loads(Path(a.manual).read_text()) if a.manual else {}
    by = defaultdict(list)
    for r in rows:
        by[r["condition"]].append(r)
        if manual.get(r["id"]):
            r["manual"] = manual[r["id"]].get(r["condition"])

    out = [f"### Overall ({rows[0]['base_model']}, {len(rows) // 2} cases)\n",
           "| Metric | Baseline | RAG |", "|---|---|---|"]
    b, g = by["baseline"], by["rag"]
    lines = [
        ("Key-term coverage (mean, 0–1)", mean(r["key_terms"] for r in b), mean(r["key_terms"] for r in g)),
        ("CWE identified correctly", rate(r["cwe_ok"] for r in b), rate(r["cwe_ok"] for r in g)),
        ("Retrieval hit@4 (expected source retrieved)", "–", rate(r.get("hit") for r in g)),
        ("Valid citation markers", "–", rate(r.get("cite_ok") for r in g)),
        ("Median latency (s)", round(st.median(r["wall_s"] for r in b), 1), round(st.median(r["wall_s"] for r in g), 1)),
        ("Mean prompt tokens", mean(r["prompt_tokens"] for r in b), mean(r["prompt_tokens"] for r in g)),
        ("Mean generation speed (tok/s)", mean(r["gen_tok_s"] for r in b), mean(r["gen_tok_s"] for r in g)),
        ("Mean prompt processing (tok/s)", mean(r["prompt_tok_s"] for r in b), mean(r["prompt_tok_s"] for r in g)),
    ]
    if manual:
        lines.insert(0, ("Correctness (manual, mean 0–2)", mean(r.get("manual") for r in b), mean(r.get("manual") for r in g)))
    out += [f"| {n} | {x} | {y} |" for n, x, y in lines]

    out += ["\n### By category (key-term coverage)\n", "| Category | n | Baseline | RAG |", "|---|---|---|---|"]
    cats = sorted({r["category"] for r in rows})
    for c in cats:
        bc, gc = [r for r in b if r["category"] == c], [r for r in g if r["category"] == c]
        out.append(f"| {c} | {len(bc)} | {mean(r['key_terms'] for r in bc)} | {mean(r['key_terms'] for r in gc)} |")

    out += ["\n### Per case\n",
            "| ID | Cat | KT base | KT RAG | CWE base | CWE RAG | Hit | Cite | Manual base/RAG | Latency base/RAG (s) |",
            "|---|---|---|---|---|---|---|---|---|---|"]
    rag = {r["id"]: r for r in g}
    for r in b:
        q = rag[r["id"]]
        man = f"{r.get('manual', '–')}/{q.get('manual', '–')}" if manual else "–"
        out.append(f"| {r['id']} | {r['category']} | {r['key_terms']} | {q['key_terms']} | {r['cwe_ok']} | "
                   f"{q['cwe_ok']} | {q.get('hit')} | {q.get('cite_ok')} | {man} | {r['wall_s']}/{q['wall_s']} |")
    print("\n".join(out).replace("None", "–"))


if __name__ == "__main__":
    main()
