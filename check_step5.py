import os
import tempfile
from nacl.signing import SigningKey
from app import create_app
from app.db import get_db
from app.seed import seed_users, DEMO_USERS
from app.security import keystore, ledger as L
from app.security.signing import unlock_sign_key


def check(name, cond):
    print("PASS" if cond else "FAIL", "-", name)


tmp = tempfile.mkdtemp()
app = create_app({"DATABASE": os.path.join(tmp, "t.db"),
                  "STORAGE_DIR": os.path.join(tmp, "storage"), "SECURE_MODE": True})
PW = {u: f"Test-{u}-123" for u in DEMO_USERS}
seed_users(app, PW)
app.app_context().push()
conn = get_db()


def priv(u):
    r = conn.execute("SELECT s.enc_private_key AS e FROM sign_keys s JOIN users u "
                     "ON u.id = s.user_id WHERE u.username = ?", (u,)).fetchone()
    return unlock_sign_key(r["e"], PW[u])


P = {u: priv(u) for u in DEMO_USERS}
SHA = "ab" * 32


def ho(frm, to, key_seq, receiver_priv=None):
    return {"from": frm, "to": to, "key_seq": key_seq, "sha256": SHA,
            "sender_sig": L.sign_handover(P[frm], "CASE-001", frm, to, key_seq, SHA),
            "receiver_sig": L.sign_handover(receiver_priv or P[to], "CASE-001", frm, to, key_seq, SHA)}


check("empty ledger verifies", L.verify_ledger(conn)["ok"])
L.append(conn, "upload", "investigator1", P["investigator1"], "CASE-001", {"file": "disk.img", "sha256": SHA})
L.append(conn, "handover", "analyst1", P["analyst1"], "CASE-001", ho("investigator1", "analyst1", 1))
L.append(conn, "view", "analyst1", P["analyst1"], "CASE-001", {"note": "opened for analysis"})
L.append(conn, "handover", "supervisor1", P["supervisor1"], "CASE-001", ho("analyst1", "supervisor1", 2))

res = L.verify_ledger(conn)
check("4 entries, whole chain verifies", res["ok"] and res["entries"] == 4)
rows = conn.execute("SELECT prev_hash, entry_hash FROM ledger ORDER BY seq").fetchall()
check("each entry links to the previous hash",
      rows[0]["prev_hash"] == L.GENESIS and all(rows[i]["prev_hash"] == rows[i - 1]["entry_hash"] for i in range(1, 4)))
check("timeline for the case shows 4 steps", len(L.timeline(conn, "CASE-001")) == 4)


def rejected(payload):
    try:
        L.append(conn, "handover", "supervisor1", P["supervisor1"], "CASE-001", payload)
        return False
    except ValueError:
        return True


bad = ho("analyst1", "supervisor1", 2)
bad["receiver_sig"] = ""
check("handover without receiver signature rejected", rejected(bad))
check("handover 'signed' by someone else rejected", rejected(ho("analyst1", "supervisor1", 2, receiver_priv=P["admin1"])))
swapped = ho("analyst1", "supervisor1", 2)
swapped["to"] = "court1"
check("signatures cannot be reused for a different receiver", rejected(swapped))
check("rejected handovers left no trace", L.verify_ledger(conn)["entries"] == 4)


# ---- tampering helpers
def row(s):
    return dict(conn.execute("SELECT * FROM ledger WHERE seq = ?", (s,)).fetchone())


def put(r):
    conn.execute("INSERT OR REPLACE INTO ledger (seq, ts, case_id, action, actor, payload, "
                 "prev_hash, entry_hash, sig) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                 (r["seq"], r["ts"], r["case_id"], r["action"], r["actor"], r["payload"],
                  r["prev_hash"], r["entry_hash"], r["sig"]))
    conn.commit()


def flagged(res, seq):
    return any(p["seq"] == seq for p in res["problems"])


FAKE = '{"note":"nothing happened"}'
orig = row(3)
conn.execute("UPDATE ledger SET payload = ? WHERE seq = 3", (FAKE,))
conn.commit()
res = L.verify_ledger(conn)
print("      console text:", [p["problem"] for p in res["problems"] if p["seq"] == 3])
check("edited entry detected (hash mismatch), names entry 3", not res["ok"] and flagged(res, 3))
put(orig)
check("restored ledger verifies again", L.verify_ledger(conn)["ok"])

fake_hash = L._entry_hash(3, orig["ts"], orig["case_id"], orig["action"], orig["actor"], FAKE, orig["prev_hash"])
conn.execute("UPDATE ledger SET payload = ?, entry_hash = ? WHERE seq = 3", (FAKE, fake_hash))
conn.commit()
res = L.verify_ledger(conn)
check("edit + recomputed hash caught (bad signature at 3, broken chain at 4)", flagged(res, 3) and flagged(res, 4))
put(orig)

o2 = row(2)
conn.execute("DELETE FROM ledger WHERE seq = 2")
conn.commit()
res = L.verify_ledger(conn)
check("deleted middle entry detected", not res["ok"] and any("missing" in p["problem"] for p in res["problems"]))
put(o2)

L.append(conn, "view", "supervisor1", P["analyst1"], "CASE-001", {"note": "forged"})
check("entry signed with someone else's key detected", flagged(L.verify_ledger(conn), 5))
conn.execute("DELETE FROM ledger WHERE seq = 5")
conn.commit()

# ---- checkpoints
o4 = row(4)
conn.execute("DELETE FROM ledger WHERE seq = 4")
conn.commit()
check("tail truncation alone is INVISIBLE to the chain (why checkpoints exist)", L.verify_ledger(conn)["ok"])
put(o4)

try:
    L.create_checkpoint(conn, "investigator1", P["investigator1"])
    denied = False
except PermissionError:
    denied = True
check("only a supervisor can sign a checkpoint", denied)
cp = L.create_checkpoint(conn, "supervisor1", P["supervisor1"])
check("supervisor checkpoint covers 4 entries and verifies", cp["upto_seq"] == 4 and L.verify_ledger(conn)["ok"])

conn.execute("DELETE FROM ledger WHERE seq = 4")
conn.commit()
res = L.verify_ledger(conn)
check("tail truncation now DETECTED via checkpoint", not res["ok"] and any("checkpoint" in p["problem"] for p in res["problems"]))
put(o4)

conn.execute("UPDATE checkpoints SET merkle_root = ?", ("00" * 32,))
conn.commit()
check("forged checkpoint root detected", not L.verify_ledger(conn)["ok"])
conn.execute("UPDATE checkpoints SET merkle_root = ?", (cp["merkle_root"],))
conn.commit()

# ---- attacker rewrites history and recomputes every hash, but has no keys
snap = [row(i) for i in range(1, 5)]
newp = '{"file":"other.img","sha256":"%s"}' % ("cd" * 32)
prev = L.GENESIS
for r in snap:
    p = newp if r["seq"] == 1 else r["payload"]
    h = L._entry_hash(r["seq"], r["ts"], r["case_id"], r["action"], r["actor"], p, prev)
    conn.execute("UPDATE ledger SET payload = ?, prev_hash = ?, entry_hash = ? WHERE seq = ?",
                 (p, prev, h, r["seq"]))
    prev = h
conn.commit()
res = L.verify_ledger(conn)
check("full history rewrite without private keys is caught", not res["ok"] and flagged(res, 1))
for r in snap:
    put(r)
check("original ledger intact and verifies", L.verify_ledger(conn)["ok"])

# ---- signing key lifecycle through real login
c = app.test_client()
c.post("/login", json={"username": "analyst1", "password": PW["analyst1"]})
r = conn.execute("SELECT u.id, s.public_key FROM users u JOIN sign_keys s ON s.user_id = u.id "
                 "WHERE u.username = 'analyst1'").fetchone()
k = keystore.get(r["id"], "sign")
check("login unlocks signing key into RAM",
      k is not None and bytes(SigningKey(k).verify_key) == bytes(r["public_key"]))
c.post("/logout")
check("logout wipes signing key too", keystore.get(r["id"], "sign") is None)