import re
import requests
from flask import Flask, request, jsonify

app = Flask(__name__)
TITLE_RE = re.compile(r"<title>(.*?)</title>", re.I | re.S)


@app.route("/chat/link-preview", methods=["POST"])
def link_preview():
    url = request.json.get("url", "")
    if not url.startswith(("http://", "https://")):
        return jsonify(error="invalid url"), 400
    r = requests.get(url, timeout=5, allow_redirects=True)
    m = TITLE_RE.search(r.text)
    return jsonify(
        url=url,
        status=r.status_code,
        title=m.group(1).strip() if m else None,
        snippet=r.text[:300],
    )
