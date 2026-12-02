import time
from flask import request, has_request_context
from ..db import get_db


def log_event(kind, severity, message, username=None):
    """Write one row to the events table (shown on the security console later).

    SECURITY: detection and monitoring. Never put passwords or keys in `message`.
    Integrity + Availability | OWASP: Logging and Monitoring Failures.
    """
    ip = request.remote_addr if has_request_context() else None
    conn = get_db()
    conn.execute(
        "INSERT INTO events (ts, kind, severity, username, ip, message) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (time.time(), kind, severity, username, ip, message),
    )
    conn.commit()