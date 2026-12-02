import os
import secrets
from app import create_app
from app.seed import seed_users, DEMO_USERS

app = create_app()
passwords = {u: secrets.token_urlsafe(12) for u in DEMO_USERS}
seed_users(app, passwords)

# Passwords go to a git-ignored file (instance/ is in .gitignore), not the console.
path = os.path.join(os.path.dirname(app.config["DATABASE"]), "demo_credentials.txt")
with open(path, "w") as f:
    for u, p in passwords.items():
        f.write(f"{u}: {p}\n")
print("Demo users created. Passwords saved in", path)