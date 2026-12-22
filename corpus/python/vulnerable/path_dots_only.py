import os
from flask import Flask, abort, request
app = Flask(__name__)

@app.route("/download")
def download():
    name = request.args.get("file")
    if ".." in name:
        abort(400)
    # os.path.join drops the folder when name starts with /
    with open(os.path.join("/var/reports", name)) as handle:  # EXPECT: path
        return {"text": handle.read()}
