import re
import time
from functools import wraps
from flask import Blueprint, request, session, jsonify, current_app, g
from werkzeug.security import check_password_hash, generate_password_hash
from .db import get_db
from .security.events import log_event
from .security.throttle import rate_limit
from cryptography.exceptions import InvalidTag
from .security import keystore
from .security.confidentiality import unlock_private_key
from .security.signing import unlock_sign_key

bp = Blueprint("auth", __name__)

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,50}$")

# Hash of a throwaway password. Checked when the username does not exist so a
# wrong username takes the same time as a wrong password (no timing leak).
# Confidentiality | OWASP: Authentication Failures.
DUMMY_HASH = generate_password_hash("not-a-real-password")


def _load_user():
    """Look the user up in the DB on EVERY request (not trusted from the cookie),
    so a deleted account or changed role takes effect immediately."""
    uid = session.get("uid")
    if uid is None:
        return None
    return get_db().execute(
        "SELECT id, username, role FROM users WHERE id = ?", (uid,)
    ).fetchone()


def login_required(view):
    """SECURITY: no session, no access.
    Confidentiality | OWASP: Broken Access Control."""
    @wraps(view)
    def wrapper(*args, **kwargs):
        user = _load_user()
        if user is None:
            return jsonify(error="Login required"), 401
        g.user = user
        return view(*args, **kwargs)
    return wrapper


def role_required(*roles):
    """SECURITY: server-side role check on every request. Denials are logged.
    The UI hiding a button is NOT security; this check is.
    Confidentiality | OWASP: Broken Access Control."""
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if g.user["role"] not in roles:
                log_event("access_denied", "warn",
                          f"{g.user['role']} tried {request.method} {request.path}",
                          g.user["username"])
                return jsonify(error="Forbidden"), 403
            return view(*args, **kwargs)
        return login_required(wrapper)
    return decorator


@bp.post("/login")
@rate_limit(10, 60)   # max 10 login attempts per IP per minute
def login():
    # SECURITY: server-side input validation. get_json() only accepts a JSON
    # content type, which also blocks simple cross-site form posts (CSRF).
    # Integrity | OWASP: Insecure Design.
    data = request.get_json(silent=True) or {}
    username, password = data.get("username"), data.get("password")
    if (not isinstance(username, str) or not USERNAME_RE.match(username)
            or not isinstance(password, str) or not (1 <= len(password) <= 128)):
        return jsonify(error="Invalid input"), 400

    secure = current_app.config["SECURE_MODE"]
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    now = time.time()

    # SECURITY: account lockout. A locked account is not even password-checked.
    # Availability + Confidentiality | OWASP: Authentication Failures.
    if row and secure and row["locked_until"] > now:
        log_event("login_blocked", "critical", "Login attempt on locked account", username)
        return jsonify(error="Invalid credentials"), 401

    if row is None or not check_password_hash(row["password_hash"], password):
        if row is None:
            check_password_hash(DUMMY_HASH, password)   # equalise timing
        else:
            fails = row["failed_attempts"] + 1
            if secure and fails >= current_app.config["MAX_FAILED_LOGINS"]:
                conn.execute("UPDATE users SET failed_attempts = 0, locked_until = ? "
                             "WHERE id = ?", (now + current_app.config["LOCKOUT_SECONDS"], row["id"]))
                log_event("account_locked", "critical",
                          f"Locked after {fails} failed logins", username)
            else:
                conn.execute("UPDATE users SET failed_attempts = ? WHERE id = ?",
                             (fails, row["id"]))
            conn.commit()
        log_event("login_failed", "warn", "Wrong credentials", username)

        # SECURITY: one generic message so attackers cannot tell which usernames
        # exist. SECURE_MODE off leaks it on purpose (demo).
        # Confidentiality | OWASP: Authentication Failures.
        if secure:
            return jsonify(error="Invalid credentials"), 401
        msg = "Unknown user" if row is None else "Wrong password"
        return jsonify(error=msg), 401

    # Success: reset counters and start a fresh session.
    conn.execute("UPDATE users SET failed_attempts = 0, locked_until = 0 WHERE id = ?",
                 (row["id"],))
    conn.commit()
    session.clear()              # drop any old session data (anti session fixation)
    session["uid"] = row["id"]
    session.permanent = True     # uses the 15 minute lifetime from config

    # SECURITY: unlock this user's two private keys (encryption + signing) with the
    # password they just typed and keep them in server RAM only until the session
    # expires. The DB holds just the encrypted keys, so a stolen database cannot
    # decrypt evidence or forge signatures. Confidentiality + Integrity |
    # OWASP: Cryptographic Failures.
    ttl = int(current_app.config["PERMANENT_SESSION_LIFETIME"].total_seconds())
    for kind, sql, unlock in (
        ("box", "SELECT enc_private_key FROM user_keys WHERE user_id = ?", unlock_private_key),
        ("sign", "SELECT enc_private_key FROM sign_keys WHERE user_id = ?", unlock_sign_key),
    ):
        kr = conn.execute(sql, (row["id"],)).fetchone()
        if kr:
            try:
                keystore.put(row["id"], unlock(kr["enc_private_key"], password), ttl, kind)
            except InvalidTag:
                log_event("key_unlock_failed", "critical",
                          f"{kind} key could not be unlocked", username)
    log_event("login_ok", "info", "Login successful", username)
    return jsonify(username=row["username"], role=row["role"])


@bp.post("/logout")
def logout():
    keystore.drop(session.get("uid"))   # wipe the private key from RAM
    session.clear()
    return jsonify(ok=True)

@bp.get("/me")
@login_required
def me():
    return jsonify(username=g.user["username"], role=g.user["role"])


# Admin manages accounts only. There is deliberately no evidence access here.
# Confidentiality | OWASP: Broken Access Control (least privilege).
@bp.get("/admin/users")
@role_required("admin")
def list_users():
    rows = get_db().execute("SELECT id, username, role, locked_until FROM users").fetchall()
    now = time.time()
    return jsonify([{"id": r["id"], "username": r["username"], "role": r["role"],
                     "locked": r["locked_until"] > now} for r in rows])