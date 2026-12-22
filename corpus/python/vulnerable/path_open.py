import os
from flask import Flask, request
app = Flask(__name__)

@app.route("/download")
def download():
    name = request.args.get("file")
    path = os.path.join("/var/reports", name)
    with open(path) as handle:  # EXPECT: path
        return {"text": handle.read()}
