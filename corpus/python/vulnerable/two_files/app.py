from flask import Flask, request
from reports import export
app = Flask(__name__)

@app.route("/export")
def run_export():
    export(request.args.get("format"))
    return {"ok": True}
