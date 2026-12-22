from flask import Flask, request
from reports import export
app = Flask(__name__)
KINDS = ["pdf", "csv"]

@app.route("/export")
def run_export():
    kind = request.args.get("format")
    export(kind if kind in KINDS else "pdf")
    export("csv")
    return {"ok": True}
