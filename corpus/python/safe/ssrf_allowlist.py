from urllib.parse import urlparse
import requests
from flask import Flask, abort, request
app = Flask(__name__)
ALLOWED = {"api.example.com", "cdn.example.com"}

@app.route("/fetch")
def fetch():
    url = request.args.get("url")
    if urlparse(url).hostname not in ALLOWED:
        abort(400)
    return {"status": requests.get(url, timeout=5).status_code}

@app.route("/weather")
def weather():
    city = request.args.get("city")
    return {"status": requests.get(f"https://api.example.com/v1/weather/{city}", timeout=5).status_code}

@app.route("/weather2")
def weather2():
    params = {"q": request.args.get("city")}
    return {"status": requests.get("https://api.example.com/v1", params=params, timeout=5).status_code}
