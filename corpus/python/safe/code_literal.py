import ast
from flask import Flask, request
app = Flask(__name__)

@app.route("/parse")
def parse():
    return {"value": ast.literal_eval(request.args.get("v", "0"))}
