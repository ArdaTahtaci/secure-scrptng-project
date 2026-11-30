#!/usr/bin/env python3
"""Re-apply the current citation check to saved results (ids = distinct retrieved files).

    python3 eval/rescore.py eval/results/*.jsonl
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_eval import cite_ok  # noqa: E402

for f in sys.argv[1:]:
    rows = [json.loads(l) for l in open(f, encoding="utf-8")]
    changed = 0
    for r in rows:
        if r["condition"] == "rag":
            new = cite_ok(r["answer"], len(dict.fromkeys(r["retrieved"])))
            changed += new != r.get("cite_ok")
            r["cite_ok"] = new
    Path(f).write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")
    print(f"{f}: {changed} cite_ok values changed")
