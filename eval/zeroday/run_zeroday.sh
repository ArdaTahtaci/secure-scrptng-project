#!/usr/bin/env bash
# Zero-day test: 13 unseen vulnerable samples + 2 secure control samples,
# baseline (plain llama3.2:3b) vs RAG (Secure Coding Assistant), fully offline.
#
#   ./eval/zeroday/run_zeroday.sh              all 15 cases, both models (about 30-40 min on CPU)
#   ./eval/zeroday/run_zeroday.sh --only Z01,Z07   only some cases
#   ./eval/zeroday/run_zeroday.sh --conds rag      only the RAG model (no summary table)
#
# Needs the setup from ./setup.sh (reads the API key from .setup.env). No internet needed.
set -euo pipefail
cd "$(dirname "$0")/../.."

[ -f .setup.env ] || { echo "ERROR: .setup.env not found. Run ./setup.sh first." >&2; exit 1; }
export OPENWEBUI_URL="${OPENWEBUI_URL:-http://localhost:${WEBUI_PORT:-3080}}"
export OPENWEBUI_API_KEY="$(grep '^OPENWEBUI_API_KEY=' .setup.env | cut -d= -f2-)"
curl -fs "$OPENWEBUI_URL/health" >/dev/null || { echo "ERROR: Open WebUI is not reachable at $OPENWEBUI_URL. Start it with ./setup.sh" >&2; exit 1; }

echo "==> Making sure the baseline preset (no RAG) exists"
python3 scripts/load_knowledge.py --skip-ingest --with-baseline --base-model llama3.2:3b >/dev/null

TAG="$(date -u +%Y%m%dT%H%MZ)"
echo "==> Running the zero-day set (each answer takes about 1 minute on CPU)"
python3 eval/run_eval.py --set zeroday --base-model llama3.2:3b --tag "$TAG" "$@"

OUT="eval/results/zeroday_llama3.2-3b_${TAG}.jsonl"
case " $* " in
  *" --conds "*) echo "Results: $OUT" ;;
  *) python3 eval/summarize.py "$OUT" > "eval/results/summary_zeroday_${TAG}.md"
     echo "Results: $OUT"
     echo "Summary: eval/results/summary_zeroday_${TAG}.md" ;;
esac
echo "Next: score each answer by hand with eval/zeroday/SCORING.md"
