import subprocess
from flask import Flask, request
app = Flask(__name__)

@app.route("/lookup")
def lookup():
    command = ["sh", "-c"]
    command.append("nslookup " + request.args["domain"])
    return {"out": subprocess.check_output(command, text=True)}  # EXPECT: cmdi
