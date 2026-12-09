import subprocess
from pathlib import Path
from flask import Flask, request, jsonify

app = Flask(__name__)
BACKUP_DIR = Path("/var/backups/projects")


@app.route("/admin/backups/restore", methods=["POST"])
def restore_backup():
    archive = request.form["archive"]
    target = request.form.get("target", "/srv/projects/restore")
    result = subprocess.run(
        f"tar -xzf {BACKUP_DIR}/{archive} -C {target}",
        shell=True, capture_output=True, text=True, timeout=120,
    )
    if result.returncode != 0:
        return jsonify(ok=False, error=result.stderr[-500:]), 500
    return jsonify(ok=True)
