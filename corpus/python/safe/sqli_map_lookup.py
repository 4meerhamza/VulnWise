import sqlite3
from flask import Flask, request
app = Flask(__name__)
ORDER = {"new": "created DESC", "cheap": "price ASC"}

@app.route("/items")
def items():
    order = ORDER.get(request.args.get("sort"), "name")
    db = sqlite3.connect("app.db")
    return {"rows": db.execute("SELECT name FROM items ORDER BY " + order).fetchall()}
