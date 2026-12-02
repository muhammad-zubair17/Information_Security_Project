import threading
import time
from collections import defaultdict, deque
from functools import wraps
from flask import request, jsonify, current_app
from .events import log_event

# Sliding window: remembers the timestamps of recent requests per key.
_hits = defaultdict(deque)
_lock = threading.Lock()


def _check(key, max_requests, window):
    """Return 0 if allowed, otherwise the seconds the caller must wait."""
    now = time.time()
    with _lock:
        q = _hits[key]
        while q and q[0] <= now - window:   # forget requests outside the window
            q.popleft()
        if len(q) >= max_requests:
            return int(q[0] + window - now) + 1
        q.append(now)
        return 0


def _reject(retry, scope):
    log_event("rate_limited", "warn", f"Throttled on {scope}, retry in {retry}s")
    resp = jsonify(error="Too many requests, slow down")
    resp.status_code = 429
    resp.headers["Retry-After"] = str(retry)
    return resp


def rate_limit(max_requests, window):
    """Per-route limit per IP. Only active when SECURE_MODE is on.

    SECURITY: stops one client from flooding a sensitive route (login, upload).
    Availability | OWASP: Insecure Design.
    """
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if current_app.config["SECURE_MODE"]:
                retry = _check((request.remote_addr, request.endpoint), max_requests, window)
                if retry:
                    return _reject(retry, request.endpoint)
            return view(*args, **kwargs)
        return wrapper
    return decorator


def global_throttle():
    """Runs before every request: overall per-IP budget per minute.

    Availability | OWASP: Insecure Design.
    """
    if not current_app.config["SECURE_MODE"]:
        return None
    retry = _check((request.remote_addr, "*"), current_app.config["GLOBAL_LIMIT"], 60)
    return _reject(retry, "global") if retry else None


def reset():
    """Clear all counters (used by tests)."""
    with _lock:
        _hits.clear()