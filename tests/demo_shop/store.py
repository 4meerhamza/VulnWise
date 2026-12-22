import hashlib
import sqlite3


def clean(text):
    return text.replace("'", "''")


class ProductStore:
    def __init__(self, path):
        self.db = sqlite3.connect(path, check_same_thread=False)

    def search(self, term):
        query = "SELECT name, price FROM products WHERE name LIKE '%" + term + "%'"
        return self.db.execute(query).fetchall()

    def delete(self, product_id):
        self.db.execute("DELETE FROM products WHERE id = ?", (product_id,))


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()
