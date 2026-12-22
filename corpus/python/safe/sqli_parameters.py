import sqlite3
from flask import Flask, request
app = Flask(__name__)

@app.route("/user")
def user():
    name = request.args.get("name")
    rows = sqlite3.connect("app.db").execute("SELECT * FROM users WHERE name = ?", (name,))
    return {"count": len(rows.fetchall())}
