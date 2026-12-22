import shlex
import subprocess
from flask import Flask, request
app = Flask(__name__)

@app.route("/ping")
def ping():
    host = request.args.get("host")
    first = subprocess.run(["ping", "-c", "1", host], capture_output=True)
    second = subprocess.run("ping -c 1 " + shlex.quote(host), shell=True, capture_output=True)
    return {"codes": [first.returncode, second.returncode]}
