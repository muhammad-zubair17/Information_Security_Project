import os
import tempfile
from nacl.public import PrivateKey
from app import create_app
from app.db import get_db
from app.seed import seed_users, DEMO_USERS
from app.security import keystore
from app.security.confidentiality import (
    generate_user_keys, unlock_private_key, protect_new_evidence,
    open_evidence, handover_evidence, open_share)


def check(name, cond):
    print("PASS" if cond else "FAIL", "-", name)


def fails(fn):
    try:
        fn()
        return False
    except Exception:
        return True


def make(name):
    pub, enc = generate_user_keys("pw-" + name)
    return pub, unlock_private_key(enc, "pw-" + name)


people = {n: make(n) for n in ["investigator1", "supervisor1", "court1", "analyst1", "admin1"]}
pub = lambda n: people[n][0]
priv = lambda n: people[n][1]
officials = [(n, pub(n)) for n in ["investigator1", "supervisor1", "court1"]]
CASE = "CASE-001"
data = b"disk image bytes " * 5000


def shares(pkg, names):
    return [open_share(pkg["sealed_shares"][n], priv(n)) for n in names]


def read(pkg, names, who, case=CASE, blob=None):
    return open_evidence(blob or pkg["blob"], pkg["wrapped"], shares(pkg, names),
                         priv(who), case, who, pkg["seq"])


pkg = protect_new_evidence(data, CASE, "investigator1", pub("investigator1"), officials)
check("ciphertext does not contain plaintext", data[:50] not in pkg["blob"])
for pair in (["investigator1", "supervisor1"], ["investigator1", "court1"], ["supervisor1", "court1"]):
    check(f"any 2 officials + custodian decrypt {pair}", read(pkg, pair, "investigator1") == data)
check("1 share alone cannot decrypt", fails(lambda: read(pkg, ["supervisor1"], "investigator1")))
check("same share twice cannot decrypt", fails(lambda: read(pkg, ["supervisor1", "supervisor1"], "investigator1")))
check("2 shares but wrong custodian key fails", fails(lambda: read(pkg, ["supervisor1", "court1"], "analyst1")))
check("admin cannot open an official's sealed share",
      fails(lambda: open_share(pkg["sealed_shares"]["supervisor1"], priv("admin1"))))
bad = bytearray(pkg["blob"]); bad[-1] ^= 1
check("tampered ciphertext rejected", fails(lambda: read(pkg, ["supervisor1", "court1"], "investigator1", blob=bytes(bad))))
check("blob moved to another case rejected", fails(lambda: read(pkg, ["supervisor1", "court1"], "investigator1", case="CASE-002")))

# Handover investigator1 -> analyst1
ho = handover_evidence(pkg["wrapped"], shares(pkg, ["supervisor1", "court1"]), priv("investigator1"),
                       CASE, "investigator1", pkg["seq"], "analyst1", pub("analyst1"), officials)
pkg2 = {"blob": pkg["blob"], **ho}
check("new custodian reads after handover", read(pkg2, ["supervisor1", "court1"], "analyst1") == data)
check("previous custodian locked out", fails(lambda: read(pkg2, ["supervisor1", "court1"], "investigator1")))
check("old shares useless after handover",
      fails(lambda: open_evidence(pkg2["blob"], pkg2["wrapped"], shares(pkg, ["supervisor1", "court1"]),
                                  priv("analyst1"), CASE, "analyst1", pkg2["seq"])))

# Key lifecycle through the real login
tmp = tempfile.mkdtemp()
app = create_app({"DATABASE": os.path.join(tmp, "t.db"),
                  "STORAGE_DIR": os.path.join(tmp, "storage"), "SECURE_MODE": True})
PW = {u: f"Test-{u}-123" for u in DEMO_USERS}
seed_users(app, PW)
c = app.test_client()
c.post("/login", json={"username": "analyst1", "password": PW["analyst1"]})
with app.app_context():
    row = get_db().execute(
        "SELECT u.id, k.public_key, k.enc_private_key FROM users u "
        "JOIN user_keys k ON k.user_id = u.id WHERE u.username = 'analyst1'").fetchone()
uid, k = row["id"], keystore.get(row["id"])
check("login unlocks private key into RAM",
      k is not None and bytes(PrivateKey(k).public_key) == bytes(row["public_key"]))
check("DB holds only the encrypted key", k not in bytes(row["enc_private_key"]))
check("wrong password cannot unlock key", fails(lambda: unlock_private_key(row["enc_private_key"], "wrong")))
c.post("/logout")
check("logout wipes key from RAM", keystore.get(uid) is None)