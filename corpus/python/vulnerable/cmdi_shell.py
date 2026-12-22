import subprocess
from flask import Flask, request
app = Flask(__name__)

@app.route("/ping")
def ping():
    host = request.args.get("host")
    out = subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True)  # EXPECT: cmdi
    return {"code": out.returncode}
