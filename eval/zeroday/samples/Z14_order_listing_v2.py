import sqlite3
from flask import Flask, request, jsonify, abort

app = Flask(__name__)
SORTABLE = {"created_at": "created_at", "total": "total", "status": "status"}


def get_db():
    return sqlite3.connect("shop.db")


@app.route("/api/orders")
def list_orders():
    customer_id = request.args.get("customer_id", type=int)
    if customer_id is None:
        abort(400)
    column = SORTABLE.get(request.args.get("sort", "created_at"))
    if column is None:
        abort(400)
    direction = "DESC" if request.args.get("desc") == "1" else "ASC"
    db = get_db()
    rows = db.execute(
        f"SELECT id, total, status, created_at FROM orders WHERE customer_id = ? ORDER BY {column} {direction}",
        (customer_id,),
    ).fetchall()
    return jsonify([dict(zip(("id", "total", "status", "created_at"), r)) for r in rows])
