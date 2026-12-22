import sqlite3
from flask import Flask, request
app = Flask(__name__)

@app.route("/item")
def item():
    page = int(request.args.get("page", 1))
    size = request.args.get("size", 10, type=int)
    db = sqlite3.connect("app.db")
    return {"rows": db.execute(f"SELECT name FROM items LIMIT {size} OFFSET {page * size}").fetchall()}
