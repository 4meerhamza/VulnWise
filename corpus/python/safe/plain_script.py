import subprocess
import sqlite3

def build():
    subprocess.run("make all", shell=True, check=True)
    subprocess.run(["git", "status"], check=True)

def tables():
    db = sqlite3.connect("app.db")
    for table in ["users", "items"]:
        print(db.execute(f"SELECT count(*) FROM {table}").fetchone())
