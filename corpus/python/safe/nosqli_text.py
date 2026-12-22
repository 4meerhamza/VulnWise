from flask import Flask, request
from pymongo import MongoClient
app = Flask(__name__)
users = MongoClient().app.users

@app.post("/find")
def find():
    body = request.get_json()
    user = users.find_one({"name": str(body["name"])})
    other = users.find_one({"name": request.form.get("name")})
    return {"ok": bool(user or other)}
