import os
from flask import Flask, jsonify
from .config import Config
from . import db
from .security.events import log_event
from .security.throttle import global_throttle


def create_app(overrides=None):
    app = Flask(__name__)
    app.config.from_object(Config)
    if overrides:                      # used by check_step2.py to run on a temp DB
        app.config.update(overrides)

    os.makedirs(os.path.dirname(app.config["DATABASE"]), exist_ok=True)
    for i in range(1, app.config["NODE_COUNT"] + 1):
        os.makedirs(os.path.join(app.config["STORAGE_DIR"], f"node{i}"), exist_ok=True)

    db.init_app(app)

    # SECURITY: every request passes the per-IP throttle before reaching any route.
    # Availability | OWASP: Insecure Design.
    app.before_request(global_throttle)

    # SECURITY: browser hardening headers. nosniff stops MIME guessing, DENY stops
    # clickjacking, CSP only allows our own scripts, no-store stops caching of
    # sensitive responses. Confidentiality | OWASP: Insecure Design.
    @app.after_request
    def add_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Content-Security-Policy"] = "default-src 'self'"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    # SECURITY: oversized uploads are rejected and logged.
    # Availability | OWASP: Logging and Monitoring Failures.
    @app.errorhandler(413)
    def too_big(e):
        log_event("upload_too_large", "warn", "Request exceeded size limit")
        return jsonify(error="Request too large"), 413

    from .auth import bp as auth_bp
    app.register_blueprint(auth_bp)
    from .routes.evidence import bp as evidence_bp
    app.register_blueprint(evidence_bp)
    from .routes.dashboard import bp as dashboard_bp
    app.register_blueprint(dashboard_bp)
    @app.route("/health")
    def health():
        return jsonify(status="ok", secure_mode=app.config["SECURE_MODE"])

    return app