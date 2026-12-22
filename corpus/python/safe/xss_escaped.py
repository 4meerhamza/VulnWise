from flask import Flask, jsonify, render_template, request
from markupsafe import escape
app = Flask(__name__)

@app.route("/a")
def a():
    return f"<p>Results for {escape(request.args.get('q', ''))}</p>"

@app.route("/b")
def b():
    return render_template("search.html", q=request.args.get("q"))

@app.route("/c")
def c():
    return jsonify(q=request.args.get("q"))

@app.route("/d")
def d():
    return {"q": request.args.get("q")}
