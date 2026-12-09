import sqlite3
from flask import Flask, request, jsonify

app = Flask(__name__)


def get_db():
    return sqlite3.connect("shop.db")


@app.route("/api/orders")
def list_orders():
    customer_id = request.args.get("customer_id", type=int)
    sort = request.args.get("sort", "created_at")
    direction = "DESC" if request.args.get("desc") == "1" else "ASC"
    db = get_db()
    rows = db.execute(
        "SELECT id, total, status, created_at FROM orders "
        "WHERE customer_id = ? ORDER BY " + sort + " " + direction,
        (customer_id,),
    ).fetchall()
    return jsonify([dict(zip(("id", "total", "status", "created_at"), r)) for r in rows])
