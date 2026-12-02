from werkzeug.security import generate_password_hash
from .db import get_db
from .security.confidentiality import generate_user_keys
from .security.signing import generate_sign_keys

DEMO_USERS = {
    "investigator1": "investigator",
    "analyst1": "analyst",
    "supervisor1": "supervisor",
    "court1": "court",
    "admin1": "admin",
}


def seed_users(app, passwords):
    """Create (or reset and unlock) the demo users and their two keypairs.

    SECURITY: only salted password HASHES and password-ENCRYPTED private keys are
    stored. NOTE: re-running this replaces keypairs, so do it before real evidence
    exists. Confidentiality | OWASP: Cryptographic Failures.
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
            uid = conn.execute("SELECT id FROM users WHERE username = ?",
                               (username,)).fetchone()["id"]
            pub, enc = generate_user_keys(passwords[username])
            conn.execute(
                "INSERT INTO user_keys (user_id, public_key, enc_private_key) VALUES (?, ?, ?) "
                "ON CONFLICT(user_id) DO UPDATE SET public_key = excluded.public_key, "
                "enc_private_key = excluded.enc_private_key",
                (uid, pub, enc),
            )
            spub, senc = generate_sign_keys(passwords[username])
            conn.execute(
                "INSERT INTO sign_keys (user_id, public_key, enc_private_key) VALUES (?, ?, ?) "
                "ON CONFLICT(user_id) DO UPDATE SET public_key = excluded.public_key, "
                "enc_private_key = excluded.enc_private_key",
                (uid, spub, senc),
            )
        conn.commit()