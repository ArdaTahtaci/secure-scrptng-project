#!/usr/bin/env bash
# One-step local setup: Open WebUI + Ollama in Docker (CPU-only), models, RAG settings, knowledge base.
#
#   ./setup.sh                 install (or resume) and start
#   WEBUI_PORT=3081 ./setup.sh use another port (default 3080)
#
# Uses its own containers (sca-webui, sca-ollama), volumes and network, so existing
# Open WebUI/Ollama installations and their knowledge bases are not touched.
# Safe to re-run: existing containers, models and uploaded files are reused.
# Extra arguments are passed to scripts/load_knowledge.py (e.g. --gpu, --skip-ingest).
set -euo pipefail
cd "$(dirname "$0")"

PORT="${WEBUI_PORT:-3080}"
WEBUI_IMAGE="ghcr.io/open-webui/open-webui:v0.13.5"
OLLAMA_IMAGE="ollama/ollama:0.40.19"
NET=sca-net; OLLAMA=sca-ollama; WEBUI=sca-webui
URL="http://localhost:$PORT"
STATE=.setup.env   # generated admin login + API key for this local instance (gitignored)

step() { printf '\n==> %s\n' "$*"; }
die()  { printf '\nERROR: %s\n' "$*" >&2; exit 1; }

step "1/6 Checking prerequisites"
command -v docker >/dev/null || die "Docker is not installed. Install Docker Desktop (macOS/Windows) or Docker Engine (Linux)."
docker info >/dev/null 2>&1 || die "Docker is installed but not running (or needs sudo). Start Docker and re-run."
command -v python3 >/dev/null || die "python3 (3.10+) is required."
python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' || die "Python 3.10+ is required, found $(python3 -V)."
mem_gb=$(( $(docker info --format '{{.MemTotal}}') / 1073741824 ))
[ "$mem_gb" -ge 5 ] || echo "WARNING: Docker has only ${mem_gb} GB RAM; 6 GB or more is recommended (Docker Desktop > Settings > Resources)."
echo "docker, python3 OK (Docker RAM: ${mem_gb} GB)"

start() {  # start NAME docker-run-args...
  local name=$1; shift
  if docker container inspect "$name" >/dev/null 2>&1; then
    docker start "$name" >/dev/null; echo "$name: reusing existing container"
  else
    docker run -d --name "$name" --network "$NET" --restart unless-stopped "$@" >/dev/null; echo "$name: created"
  fi
}

step "2/6 Starting containers (first run downloads about 6 GB of images)"
docker network inspect "$NET" >/dev/null 2>&1 || docker network create "$NET" >/dev/null
start "$OLLAMA" -v sca-ollama:/root/.ollama "$OLLAMA_IMAGE"
start "$WEBUI" -p "127.0.0.1:$PORT:8080" -e "OLLAMA_BASE_URL=http://$OLLAMA:11434" \
      -v sca-webui:/app/backend/data "$WEBUI_IMAGE" \
  || die "Could not start $WEBUI. If port $PORT is in use: docker rm $WEBUI; WEBUI_PORT=3081 ./setup.sh"

step "3/6 Downloading models into the Ollama container (about 2.3 GB, skipped if present)"
for m in llama3.2:3b nomic-embed-text; do
  docker exec "$OLLAMA" ollama pull "$m" >/dev/null 2>&1 || die "ollama pull $m failed. Check the internet connection and re-run."
  echo "$m OK"
done

step "4/6 Waiting for Open WebUI at $URL (first start can take a few minutes)"
for i in $(seq 1 180); do
  curl -fs "$URL/health" >/dev/null 2>&1 && break
  [ "$i" -eq 180 ] && die "Open WebUI did not start. See: docker logs $WEBUI"
  sleep 2
done
echo "Open WebUI is up"

step "5/6 Creating the local admin account and API key"
python3 - "$URL" "$STATE" <<'PY' || die "Could not set up the admin account. If you created an account by hand on this instance, delete it with: docker rm -f sca-webui && docker volume rm sca-webui"
import json, pathlib, secrets, sys, urllib.error, urllib.request
url, state = sys.argv[1], pathlib.Path(sys.argv[2])
cfg = dict(l.split("=", 1) for l in state.read_text().splitlines() if "=" in l) if state.exists() else {}

def call(method, path, body=None, token=None):
    req = urllib.request.Request(url + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json", **({"Authorization": f"Bearer {token}"} if token else {})})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read() or b"null")

try:
    if cfg.get("OPENWEBUI_API_KEY"):
        call("GET", "/api/v1/auths/", token=cfg["OPENWEBUI_API_KEY"])
        print("existing API key is valid"); sys.exit(0)
except urllib.error.HTTPError:
    pass
try:
    if cfg.get("ADMIN_EMAIL"):
        tok = call("POST", "/api/v1/auths/signin", {"email": cfg["ADMIN_EMAIL"], "password": cfg["ADMIN_PASSWORD"]})["token"]
    else:
        cfg.update(ADMIN_EMAIL="admin@local.test", ADMIN_PASSWORD=secrets.token_urlsafe(12))
        tok = call("POST", "/api/v1/auths/signup", {"name": "Admin", "email": cfg["ADMIN_EMAIL"], "password": cfg["ADMIN_PASSWORD"]})["token"]
    conf = call("GET", "/api/v1/auths/admin/config", token=tok)
    call("POST", "/api/v1/auths/admin/config", dict(conf, ENABLE_API_KEYS=True), tok)
    cfg["OPENWEBUI_API_KEY"] = call("POST", "/api/v1/auths/api_key", token=tok)["api_key"]
except urllib.error.HTTPError as e:
    sys.exit(f"Open WebUI answered HTTP {e.code}: {e.read()[:200]!r}")
state.write_text("".join(f"{k}={v}\n" for k, v in cfg.items()))
state.chmod(0o600)
print(f"admin account ready (login saved in {state})")
PY

step "6/6 Applying CPU-only RAG settings and loading the knowledge base (88 files; 3-15 min on CPU)"
OPENWEBUI_URL="$URL" OPENWEBUI_API_KEY="$(grep '^OPENWEBUI_API_KEY=' "$STATE" | cut -d= -f2-)" \
  python3 scripts/load_knowledge.py --apply-settings --base-model llama3.2:3b --ollama-url "http://$OLLAMA:11434" "$@" \
  || die "Setup script failed (see message above). It is safe to run ./setup.sh again; finished uploads are skipped."

cat <<MSG

Done. Open $URL
  Login:  $(grep '^ADMIN_EMAIL=' "$STATE" | cut -d= -f2-) / $(grep '^ADMIN_PASSWORD=' "$STATE" | cut -d= -f2-)
  Model:  Secure Coding Assistant (CPU-only)
  Verify: docker exec $OLLAMA ollama ps     # after a question: PROCESSOR = 100% CPU
  Stop:   docker stop $WEBUI $OLLAMA        # start again with ./setup.sh
  Remove: docker rm -f $WEBUI $OLLAMA && docker volume rm sca-webui sca-ollama && docker network rm $NET
MSG
