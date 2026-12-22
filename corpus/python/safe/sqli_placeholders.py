import sqlite3
from flask import Flask, request
app = Flask(__name__)
TABLE = "users"

@app.route("/users")
def users():
    ids = request.args.getlist("id")
    marks = ",".join("?" * len(ids))
    db = sqlite3.connect("app.db")
    query = f"SELECT name FROM {TABLE} WHERE id IN ({marks})"
    query += " ORDER BY name"
    return {"names": [r[0] for r in db.execute(query, ids)]}
