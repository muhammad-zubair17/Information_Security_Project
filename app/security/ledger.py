"""CustodyLock integrity, part 2: hash-chained, Ed25519-signed custody ledger with
dual-signed handovers and supervisor-signed Merkle checkpoints."""
import hashlib
import hmac
import json
import time
from .integrity import merkle_root, _leaf
from .signing import sign, verify_sig

GENESIS = "0" * 64   # prev_hash of the very first entry


# ------------------------------------------------------------------- helpers
def _canon(obj):
    # Canonical JSON: same data always gives the same bytes, so hashes and
    # signatures are reproducible. Integrity | OWASP: Software and Data Integrity Failures.
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _hex(s):
    try:
        return bytes.fromhex(s)
    except (ValueError, TypeError):
        return b""


def _entry_hash(seq, ts, case_id, action, actor, payload, prev_hash):
    # SECURITY: the hash covers every field AND the previous hash, which is what
    # chains the entries. Change anything and every later link breaks.
    # Integrity | OWASP: Software and Data Integrity Failures.
    data = _canon([seq, ts, case_id, action, actor, payload, prev_hash]).encode()
    return hashlib.sha256(b"custodylock-ledger-v1|" + data).hexdigest()


def _registered_keys(conn):
    """username -> (public_key, role), read from the DB at verification time."""
    rows = conn.execute(
        "SELECT u.username, u.role, s.public_key FROM users u "
        "JOIN sign_keys s ON s.user_id = u.id").fetchall()
    return {r["username"]: (bytes(r["public_key"]), r["role"]) for r in rows}


def _ledger_root(hash_hexes):
    return merkle_root([_leaf(_hex(h)) for h in hash_hexes]).hex()


# ---------------------------------------------------------- dual-signed handover
def handover_statement(case_id, frm, to, key_seq, sha256, evidence_id=None):
    if evidence_id is not None:
        fields = [evidence_id, case_id, frm, to, key_seq, sha256]
        return b"custodylock-handover-v2|" + _canon(fields).encode()

    # Earlier ledger entries and the Step 5 checks use this format.
    fields = [case_id, frm, to, key_seq, sha256]
    return b"custodylock-handover-v1|" + _canon(fields).encode()


def sign_handover(priv, case_id, frm, to, key_seq, sha256, evidence_id=None):
    statement = handover_statement(case_id, frm, to, key_seq, sha256, evidence_id)
    return sign(priv, statement).hex()


def _handover_ok(keys, case_id, p):
    try:
        frm, to = p["from"], p["to"]
        stmt = handover_statement(
            case_id, frm, to, p["key_seq"], p["sha256"], p.get("evidence_id")
        )
        return (frm != to
                and verify_sig(keys[frm][0], stmt, _hex(p["sender_sig"]))
                and verify_sig(keys[to][0], stmt, _hex(p["receiver_sig"])))
    except (KeyError, TypeError, ValueError):
        return False


# --------------------------------------------------------------------- append
def append(conn, action, actor, actor_priv, case_id="", payload=None, *, commit=True):
    """Append a signed entry, optionally inside the caller's transaction."""
    payload = payload or {}

    if action == "handover" and not _handover_ok(_registered_keys(conn), case_id, payload):
        raise ValueError("handover must be signed by both sender and receiver")

    payload_str = _canon(payload)
    ts = int(time.time() * 1000)

    if commit:
        if conn.in_transaction:
            conn.commit()
        conn.execute("BEGIN IMMEDIATE")
    elif not conn.in_transaction:
        raise ValueError("caller must start a transaction")

    try:
        last = conn.execute(
            "SELECT seq, entry_hash FROM ledger ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        seq = last["seq"] + 1 if last else 1
        prev = last["entry_hash"] if last else GENESIS
        entry_hash = _entry_hash(seq, ts, case_id, action, actor, payload_str, prev)
        signature = sign(actor_priv, bytes.fromhex(entry_hash)).hex()

        conn.execute(
            "INSERT INTO ledger "
            "(seq, ts, case_id, action, actor, payload, prev_hash, entry_hash, sig) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (seq, ts, case_id, action, actor, payload_str, prev, entry_hash, signature),
        )
        if commit:
            conn.commit()
    except Exception:
        if commit:
            conn.rollback()
        raise

    return {"seq": seq, "entry_hash": entry_hash}

# ---------------------------------------------------------------- checkpoints
def _cp_message(upto_seq, root):
    return b"custodylock-checkpoint-v1|" + _canon([upto_seq, root]).encode()


def create_checkpoint(conn, supervisor, priv):
    """Supervisor signs the Merkle root of every entry so far. Refuses to sign a
    ledger that already fails verification.
    Integrity | OWASP: Software and Data Integrity Failures."""
    keys = _registered_keys(conn)
    if supervisor not in keys or keys[supervisor][1] != "supervisor":
        raise PermissionError("only a supervisor can sign checkpoints")
    if not verify_ledger(conn)["ok"]:
        raise ValueError("refusing to checkpoint a ledger that fails verification")
    rows = conn.execute("SELECT seq, entry_hash FROM ledger ORDER BY seq").fetchall()
    if not rows:
        raise ValueError("ledger is empty")
    upto, root = rows[-1]["seq"], _ledger_root([r["entry_hash"] for r in rows])
    sig = sign(priv, _cp_message(upto, root)).hex()
    conn.execute("INSERT INTO checkpoints (upto_seq, merkle_root, ts, supervisor, sig) "
                 "VALUES (?, ?, ?, ?, ?)", (upto, root, int(time.time() * 1000), supervisor, sig))
    conn.commit()
    return {"upto_seq": upto, "merkle_root": root}


# --------------------------------------------------------------- verification
def verify_ledger(conn):
    """Check the whole ledger. Returns {"ok", "entries", "checkpoints", "problems"}
    where every problem names the exact entry and the reason.
    Integrity | OWASP: Software and Data Integrity Failures."""
    keys = _registered_keys(conn)
    problems, hashes = [], {}
    rows = conn.execute("SELECT * FROM ledger ORDER BY seq").fetchall()
    expected, prev = 1, GENESIS
    for r in rows:
        seq = r["seq"]
        if seq != expected:
            problems.append({"seq": expected, "problem": f"missing entry (expected {expected}, found {seq})"})
            expected = seq
        if r["prev_hash"] != prev:
            problems.append({"seq": seq, "problem": "chain broken: prev_hash does not match the previous entry"})
        calc = _entry_hash(seq, r["ts"], r["case_id"], r["action"], r["actor"], r["payload"], r["prev_hash"])
        if not hmac.compare_digest(calc, r["entry_hash"]):
            problems.append({"seq": seq, "problem": "entry content altered (hash mismatch)"})
        k = keys.get(r["actor"])
        if k is None or not verify_sig(k[0], _hex(r["entry_hash"]), _hex(r["sig"])):
            problems.append({"seq": seq, "problem": f"invalid signature for actor {r['actor']}"})
        if r["action"] == "handover":
            try:
                ok = _handover_ok(keys, r["case_id"], json.loads(r["payload"]))
            except ValueError:
                ok = False
            if not ok:
                problems.append({"seq": seq, "problem": "handover is missing a valid sender or receiver signature"})
        hashes[seq] = r["entry_hash"]
        prev, expected = r["entry_hash"], seq + 1

    cps = conn.execute("SELECT * FROM checkpoints ORDER BY id").fetchall()
    for cp in cps:
        upto = cp["upto_seq"]
        k = keys.get(cp["supervisor"])
        if (k is None or k[1] != "supervisor"
                or not verify_sig(k[0], _cp_message(upto, cp["merkle_root"]), _hex(cp["sig"]))):
            problems.append({"seq": upto, "problem": "checkpoint signature invalid"})
        missing = [s for s in range(1, upto + 1) if s not in hashes]
        if missing:
            problems.append({"seq": upto, "problem": f"ledger shorter than signed checkpoint (missing {missing[:5]})"})
        elif _ledger_root([hashes[s] for s in range(1, upto + 1)]) != cp["merkle_root"]:
            problems.append({"seq": upto, "problem": "history rewritten since checkpoint (Merkle root differs)"})
    return {"ok": not problems, "entries": len(rows), "checkpoints": len(cps), "problems": problems}


def timeline(conn, case_id):
    """Who held what and when, for the dashboard."""
    rows = conn.execute("SELECT seq, ts, action, actor, payload FROM ledger "
                        "WHERE case_id = ? ORDER BY seq", (case_id,)).fetchall()
    return [{"seq": r["seq"], "ts": r["ts"], "action": r["action"], "actor": r["actor"],
             "payload": json.loads(r["payload"])} for r in rows]