import re
import subprocess
from flask import Flask, request, jsonify, abort

app = Flask(__name__)
NAME_RE = re.compile(r"^[a-z0-9_-]{1,64}\.(png|jpg)$")
MEDIA_DIR = "/srv/media"


@app.route("/media/info")
def image_info():
    name = request.args.get("name", "")
    if not NAME_RE.fullmatch(name):
        abort(400)
    out = subprocess.run(
        ["identify", "-format", "%w %h", f"{MEDIA_DIR}/{name}"],
        capture_output=True, text=True, timeout=10, check=False,
    )
    if out.returncode != 0:
        abort(404)
    width, height = out.stdout.split()
    return jsonify(width=int(width), height=int(height))
