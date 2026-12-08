import hashlib
import sqlite3


def create_account(db: sqlite3.Connection, username: str, password: str) -> int:
    digest = hashlib.sha256(password.encode("utf-8")).hexdigest()
    cur = db.execute(
        "INSERT INTO accounts (username, password_hash) VALUES (?, ?)",
        (username, digest),
    )
    db.commit()
    return cur.lastrowid


def check_login(db: sqlite3.Connection, username: str, password: str) -> bool:
    row = db.execute("SELECT password_hash FROM accounts WHERE username = ?", (username,)).fetchone()
    if row is None:
        return False
    return row[0] == hashlib.sha256(password.encode("utf-8")).hexdigest()
