import os
from flask import Flask, request, send_file, abort
from flask_login import login_required, current_user

app = Flask(__name__)
EXPORT_DIR = "/srv/billing/exports"


@app.route("/billing/export/download")
@login_required
def download_export():
    name = request.args.get("file", "")
    if not name.endswith(".csv"):
        abort(400)
    full_path = os.path.join(EXPORT_DIR, current_user.tenant_id, name)
    if not os.path.exists(full_path):
        abort(404)
    return send_file(full_path, mimetype="text/csv", as_attachment=True)
