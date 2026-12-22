from flask import Flask
app = Flask(__name__)
app.config["SECRET_KEY"] = "k3J9xQ2vLm7Zt8Rw"  # EXPECT: secret
DB_PASSWORD = "Winter2024!prod"  # EXPECT: secret
