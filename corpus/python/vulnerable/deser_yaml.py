import yaml
from flask import Flask, request
app = Flask(__name__)

@app.post("/config")
def config():
    data = yaml.load(request.data, Loader=yaml.Loader)  # EXPECT: deser
    return {"keys": len(data)}
