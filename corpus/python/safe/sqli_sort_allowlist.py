import sqlite3
from flask import Flask, abort, request
app = Flask(__name__)
COLUMNS = {"name", "created", "price"}

@app.route("/items")
def items():
    column = request.args.get("sort", "name")
    if column not in COLUMNS:
        abort(400)
    db = sqlite3.connect("app.db")
    return {"rows": db.execute(f"SELECT name FROM items ORDER BY {column}").fetchall()}
