import os
from flask import Flask, jsonify
from .config import Config
from . import db


def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)

    # Create the DB folder and the 5 simulated storage nodes.
    os.makedirs(os.path.dirname(app.config["DATABASE"]), exist_ok=True)
    for i in range(1, app.config["NODE_COUNT"] + 1):
        os.makedirs(os.path.join(app.config["STORAGE_DIR"], f"node{i}"), exist_ok=True)

    db.init_app(app)

    @app.route("/health")
    def health():
        return jsonify(status="ok", secure_mode=app.config["SECURE_MODE"])

    return app