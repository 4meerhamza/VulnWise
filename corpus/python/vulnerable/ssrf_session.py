import requests
from flask import Flask, request
app = Flask(__name__)
client = requests.Session()

@app.post("/hook")
def hook():
    target = request.get_json()["callback"]
    return {"status": client.post(target, json={}).status_code}  # EXPECT: ssrf
