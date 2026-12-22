import os
from flask import Flask, request
app = Flask(__name__)

@app.post("/run")
def run():
    chosen = ""
    for name in request.form.keys():
        if name.startswith("job_"):
            chosen = name
            break
    os.system("runner " + chosen)  # EXPECT: cmdi
    return {"ok": True}
