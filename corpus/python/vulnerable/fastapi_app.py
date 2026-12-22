import subprocess
from fastapi import FastAPI
app = FastAPI()

@app.get("/convert")
def convert(name: str, size: int):
    subprocess.run(f"convert {name} -resize {size} out.png", shell=True)  # EXPECT: cmdi
    return {"ok": True}
