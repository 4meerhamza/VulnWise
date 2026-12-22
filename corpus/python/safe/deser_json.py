import json
import yaml
from flask import Flask, request
app = Flask(__name__)

@app.post("/load")
def load():
    first = json.loads(request.data)
    second = yaml.safe_load(request.data)
    third = yaml.load(request.data, Loader=yaml.SafeLoader)
    return {"n": len(first) + len(second) + len(third)}
