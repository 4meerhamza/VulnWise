import sqlite3
from flask import Flask, request
app = Flask(__name__)

def search_term():
    return request.args["q"].strip()

def run_search(db, term):
    sql = "SELECT id FROM items WHERE title LIKE '%" + term + "%'"
    return db.execute(sql).fetchall()  # EXPECT: sqli

@app.get("/search")
def search():
    db = sqlite3.connect("app.db")
    return {"ids": [r[0] for r in run_search(db, search_term())]}
