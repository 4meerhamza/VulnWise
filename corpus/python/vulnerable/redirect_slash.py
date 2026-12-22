from flask import Flask, redirect, request
app = Flask(__name__)

@app.route("/go")
def go():
    target = request.args.get("next", "/")
    if not target.startswith("/"):
        target = "/"
    return redirect(target)  # EXPECT: redirect
