"""Demo shop. Vulnerable on purpose: do not run this on a server."""

import pickle
import sqlite3
from urllib.parse import urlparse

import requests
from flask import Flask, abort, redirect, render_template, request, session

from helpers import make_thumbnail, new_reset_token
from store import ProductStore, clean

app = Flask(__name__)
app.config["SECRET_KEY"] = "sh0p-Pr0d-9f2c7be1"
store = ProductStore("shop.db")
SORT_COLUMNS = {"name", "price"}
PARTNERS = {"api.partner.example", "cdn.partner.example"}


@app.route("/search")
def search():
    term = request.args.get("q", "")
    products = store.search(term)
    return render_template("search.html", term=term, products=products)


@app.route("/customer")
def customer():
    name = clean(request.args.get("name", ""))
    row = store.db.execute(f"SELECT * FROM customers WHERE name = '{name}'").fetchone()
    return {"found": row is not None}


@app.route("/products")
def products():
    column = request.args.get("sort", "name")
    if column not in SORT_COLUMNS:
        abort(400)
    return {"products": store.db.execute(f"SELECT name FROM products ORDER BY {column}").fetchall()}


@app.route("/invoice")
def invoice():
    with open("invoices/" + request.args["file"]) as handle:
        return {"text": handle.read()}


@app.route("/thumbnail")
def thumbnail():
    make_thumbnail(request.args.get("image"), request.args.get("size", 200, type=int))
    return {"ok": True}


@app.route("/preview")
def preview():
    url = request.args.get("url", "")
    if "partner.example" not in url:
        abort(400)
    return {"status": requests.get(url, timeout=5).status_code}


@app.route("/partner")
def partner():
    url = request.args.get("url", "")
    if urlparse(url).hostname not in PARTNERS:
        abort(400)
    return {"status": requests.get(url, timeout=5).status_code}


@app.route("/hello")
def hello():
    return f"<h1>Welcome back, {request.args.get('name')}!</h1>"


@app.route("/leave")
def leave():
    return redirect(request.args.get("to"))


@app.route("/cart")
def cart():
    return {"items": len(pickle.loads(bytes.fromhex(request.cookies.get("cart", ""))))}


@app.route("/orders/<int:order_id>")
def order(order_id):
    db = sqlite3.connect("shop.db")
    return {"order": db.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()}


@app.route("/admin/delete-product", methods=["POST"])
def delete_product():
    store.delete(request.form["id"])
    return {"ok": True}


@app.route("/forgot", methods=["POST"])
def forgot():
    session["reset"] = new_reset_token()
    return {"ok": True}


if __name__ == "__main__":
    app.run(debug=True)
