import ldap3
from flask import Flask, request
app = Flask(__name__)

@app.route("/person")
def person():
    conn = ldap3.Connection("ldap://localhost")
    conn.search("dc=example,dc=com", "(uid=" + request.args["uid"] + ")")  # EXPECT: ldapi
    return {"n": len(conn.entries)}
