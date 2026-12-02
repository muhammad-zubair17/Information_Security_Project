from werkzeug.security import generate_password_hash
from .db import get_db

DEMO_USERS = {
    "investigator1": "investigator",
    "analyst1": "analyst",
    "supervisor1": "supervisor",
    "court1": "court",
    "admin1": "admin",
}


def seed_users(app, passwords):
    """Create (or reset and unlock) the demo users.

    SECURITY: only salted password HASHES are stored, never the passwords.
    Confidentiality | OWASP: Cryptographic Failures.
    """
    with app.app_context():
        conn = get_db()
        for username, role in DEMO_USERS.items():
            conn.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?) "
                "ON CONFLICT(username) DO UPDATE SET password_hash = excluded.password_hash, "
                "role = excluded.role, failed_attempts = 0, locked_until = 0",
                (username, generate_password_hash(passwords[username]), role),
            )
        conn.commit()