from flask import Flask, redirect, request, url_for
app = Flask(__name__)
PAGES = {"home": "/", "help": "/help"}

@app.route("/go")
def go():
    return redirect(PAGES.get(request.args.get("page"), "/"))

@app.route("/profile")
def profile():
    return redirect(url_for("show", name=request.args.get("name")))
