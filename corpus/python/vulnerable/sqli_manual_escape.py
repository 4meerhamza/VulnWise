import sqlite3
from flask import Flask, request
app = Flask(__name__)

def clean(text):
    return text.replace("'", "''")

@app.route("/user")
def user():
    name = clean(request.args.get("name", ""))
    db = sqlite3.connect("app.db")
    return {"n": len(db.execute("SELECT * FROM users WHERE name='%s'" % name).fetchall())}  # EXPECT: sqli
