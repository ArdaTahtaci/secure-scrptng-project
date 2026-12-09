import os
import secrets
from flask import Flask, request, abort, send_from_directory
from flask_login import login_required, current_user

app = Flask(__name__)
AVATAR_DIR = "/srv/app/avatars"
ALLOWED = {".png", ".jpg", ".jpeg"}
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024


@app.route("/me/avatar", methods=["POST"])
@login_required
def upload_avatar():
    f = request.files.get("avatar")
    if f is None:
        abort(400)
    ext = os.path.splitext(f.filename or "")[1].lower()
    if ext not in ALLOWED:
        abort(400)
    name = f"{current_user.id}_{secrets.token_hex(8)}{ext}"
    f.save(os.path.join(AVATAR_DIR, name))
    return {"avatar": name}


@app.route("/avatars/<path:name>")
def get_avatar(name):
    return send_from_directory(AVATAR_DIR, name)
