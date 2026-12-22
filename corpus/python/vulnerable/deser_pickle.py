import base64
import pickle
from flask import Flask, request
app = Flask(__name__)

@app.route("/load")
def load():
    raw = base64.b64decode(request.cookies.get("prefs"))
    return {"prefs": str(pickle.loads(raw))}  # EXPECT: deser
