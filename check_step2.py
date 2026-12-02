import os
import tempfile
from app import create_app
from app.db import get_db
from app.seed import seed_users, DEMO_USERS
from app.security import throttle

tmp = tempfile.mkdtemp()
app = create_app({"DATABASE": os.path.join(tmp, "t.db"),
                  "STORAGE_DIR": os.path.join(tmp, "storage"),
                  "SECURE_MODE": True})
PW = {u: f"Test-{u}-123" for u in DEMO_USERS}
seed_users(app, PW)
c = app.test_client()


def check(name, cond):
    print("PASS" if cond else "FAIL", "-", name)


def login(u, p):
    return c.post("/login", json={"username": u, "password": p})


check("health ok", c.get("/health").status_code == 200)
check("/me without login is 401", c.get("/me").status_code == 401)
check("valid login works", login("investigator1", PW["investigator1"]).status_code == 200)
check("/me works after login", c.get("/me").status_code == 200)
check("investigator blocked from admin route (403)", c.get("/admin/users").status_code == 403)
c.post("/logout")
check("logout ends the session", c.get("/me").status_code == 401)

login("admin1", PW["admin1"])
check("admin can list users", c.get("/admin/users").status_code == 200)
c.post("/logout")

for _ in range(5):
    login("investigator1", "wrong-password")
check("account locked after 5 failures (even with right password)",
      login("investigator1", PW["investigator1"]).status_code == 401)

codes = [login("nobody", "x").status_code for _ in range(15)]
check("login flood gets 429", 429 in codes)

# Vulnerable mode: the same attacks now succeed.
app.config["SECURE_MODE"] = False
throttle.reset()
for _ in range(8):
    login("analyst1", "wrong")
check("[SECURE_MODE off] brute force is not stopped",
      login("analyst1", PW["analyst1"]).status_code == 200)
check("[SECURE_MODE off] usernames leak",
      "Unknown user" in login("ghost", "x").get_json()["error"])

with app.app_context():
    n = get_db().execute("SELECT COUNT(*) FROM events").fetchone()[0]
check("security events were logged", n > 0)