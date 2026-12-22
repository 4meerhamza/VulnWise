import requests
from flask import Flask, make_response
app = Flask(__name__)

@app.route("/")
def home():
    data = requests.get("https://internal.example/api", verify=False, timeout=5)  # EXPECT: tls
    resp = make_response("ok")
    resp.set_cookie("session_id", data.text)  # EXPECT: cookie
    return resp

if __name__ == "__main__":
    app.run(debug=True)  # EXPECT: debug
