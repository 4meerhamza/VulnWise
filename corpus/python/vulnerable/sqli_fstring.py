import sqlite3
from flask import Flask, request
app = Flask(__name__)

@app.route("/user")
def user():
    name = request.args.get("name")
    query = f"SELECT * FROM users WHERE name = '{name}'"
    rows = sqlite3.connect("app.db").execute(query)  # EXPECT: sqli
    return {"count": len(rows.fetchall())}
