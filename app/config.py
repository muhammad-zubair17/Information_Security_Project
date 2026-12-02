import os
from datetime import timedelta
from dotenv import load_dotenv

load_dotenv()  # reads .env so secrets never live in code

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Config:
    # SECURITY: signing key for session cookies comes from .env, never hardcoded.
    # Confidentiality | OWASP: Cryptographic Failures.
    # If it is missing the app crashes on purpose instead of running insecurely.
    SECRET_KEY = os.environ["SECRET_KEY"]

    # Master switch for the before/after demo (1 = secure, 0 = vulnerable).
    SECURE_MODE = os.getenv("SECURE_MODE", "1") == "1"

    DATABASE = os.path.join(BASE_DIR, "instance", "locker.db")
    STORAGE_DIR = os.path.join(BASE_DIR, "storage")
    NODE_COUNT = 5  # simulated storage nodes (node1..node5)

    # SECURITY: hardened session cookie.
    # HttpOnly blocks JavaScript from reading it, SameSite limits cross-site sends,
    # 15 minute expiry shrinks the window if a cookie is stolen.
    # Confidentiality | OWASP: Authentication Failures.
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = False  # True needs HTTPS; we run on http://localhost
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=15)

    # SECURITY: reject oversized requests before reading them (10 MB).
    # Availability | OWASP: Insecure Design.
    MAX_CONTENT_LENGTH = 10 * 1024 * 1024
    
    # SECURITY: brute force limits. 5 wrong passwords locks the account for 2 minutes.
    # Availability + Confidentiality | OWASP: Authentication Failures.
    MAX_FAILED_LOGINS = 5
    LOCKOUT_SECONDS = 120

    # SECURITY: per-IP request budget across the whole app (requests per minute).
    # Availability | OWASP: Insecure Design.
    GLOBAL_LIMIT = 300