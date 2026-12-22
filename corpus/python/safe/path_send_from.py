import os
from flask import Flask, abort, request, send_from_directory
from werkzeug.utils import secure_filename
app = Flask(__name__)
BASE = os.path.realpath("/var/reports")

@app.route("/a")
def a():
    return send_from_directory(BASE, request.args["file"])

@app.route("/b")
def b():
    with open(os.path.join(BASE, secure_filename(request.args["file"]))) as handle:
        return {"text": handle.read()}

@app.route("/c")
def c():
    path = os.path.realpath(os.path.join(BASE, request.args["file"]))
    if not path.startswith(BASE + os.sep):
        abort(403)
    with open(path) as handle:
        return {"text": handle.read()}
