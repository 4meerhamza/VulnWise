import sqlite3
from flask import Flask, request
app = Flask(__name__)

class UserStore:
    def __init__(self, path):
        self.db = sqlite3.connect(path)

    def find(self, email):
        return self.db.execute(f"SELECT * FROM users WHERE email = '{email}'").fetchone()  # EXPECT: sqli

@app.post("/find")
def find():
    store = UserStore("app.db")
    row = store.find(request.form["email"])
    return {"found": row is not None}
