import sqlite3
from flask import Flask, request, session
app = Flask(__name__)

@app.post("/admin/delete-user")
def delete_user():  # EXPECT: noauth EXPECT: csrf
    db = sqlite3.connect("app.db")
    db.execute("DELETE FROM users WHERE id = ?", (request.form["id"],))
    return {"ok": True}

@app.post("/avatar")
def avatar():
    f = request.files["photo"]
    f.save("/srv/uploads/latest.bin")  # EXPECT: upload
    return {"ok": True}

@app.get("/orders/<int:order_id>")
def order(order_id):
    db = sqlite3.connect("app.db")
    return {"o": db.execute("SELECT total FROM orders WHERE id = ?", (order_id,)).fetchone()}  # EXPECT: idor
