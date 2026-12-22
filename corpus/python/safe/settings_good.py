import hashlib
import os
import secrets
import random
import requests
from flask import Flask, make_response
app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]
API_KEY = os.getenv("API_KEY")
PASSWORD_FIELD = "password"
password_label = "Your password"
token_url = "https://auth.example.com/token"

def cache_name(path):
    return hashlib.sha256(path.encode()).hexdigest()

def make_token():
    return secrets.token_urlsafe(32)

def pick_colour():
    return random.choice(["red", "green"])

@app.route("/")
def home():
    data = requests.get("https://api.example.com", timeout=5)
    resp = make_response("ok")
    resp.set_cookie("session_id", data.text, secure=True, httponly=True, samesite="Lax")
    resp.set_cookie("theme", "dark")
    return resp

if __name__ == "__main__":
    app.run(debug=os.environ.get("APP_DEBUG") == "1")
