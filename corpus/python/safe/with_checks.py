import sqlite3
from flask import Flask, abort, request
from flask_login import current_user, login_required
from flask_wtf import CSRFProtect
app = Flask(__name__)
CSRFProtect(app)
ALLOWED_EXTENSIONS = {"png", "jpg"}

@app.post("/admin/delete-user")
@login_required
def delete_user():
    if not current_user.is_admin:
        abort(403)
    db = sqlite3.connect("app.db")
    db.execute("DELETE FROM users WHERE id = ?", (request.form["id"],))
    return {"ok": True}

@app.post("/avatar")
@login_required
def avatar():
    f = request.files["photo"]
    if f.filename.rsplit(".", 1)[-1].lower() not in ALLOWED_EXTENSIONS:
        abort(400)
    f.save("/srv/uploads/latest.bin")
    return {"ok": True}

@app.get("/orders/<int:order_id>")
@login_required
def order(order_id):
    db = sqlite3.connect("app.db")
    row = db.execute("SELECT total FROM orders WHERE id = ? AND user_id = ?", (order_id, current_user.id)).fetchone()
    return {"o": row}
