import subprocess
from fastapi import FastAPI
app = FastAPI()

@app.get("/resize")
def resize(size: int):
    subprocess.run(f"convert in.png -resize {size} out.png", shell=True)
    return {"size": size}
