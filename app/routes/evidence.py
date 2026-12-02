"""Evidence routes. Approval tickets expire after five minutes."""
import hashlib
import io
import json
import time
from pathlib import Path
from uuid import uuid4

from flask import Blueprint, abort, current_app, g, jsonify, request, send_file
from itsdangerous import BadData, URLSafeTimedSerializer
from werkzeug.utils import secure_filename

from ..auth import role_required
from ..db import get_db
from ..security import availability, confidentiality as crypto, integrity, keystore, ledger


bp = Blueprint("evidence", __name__, url_prefix="/evidence")

ROLES = ("investigator", "analyst", "supervisor", "court")
OFFICIALS = ("investigator", "supervisor", "court")


def serializer():
    return URLSafeTimedSerializer(current_app.secret_key, salt="evidence-operation-v1")


def key(kind):
    value = keystore.get(g.user["id"], kind)
    if value is None:
        abort(401, "Sign in again to unlock your key")
    return value


def body():
    value = request.get_json(silent=True)
    if not isinstance(value, dict):
        abort(400, "Expected a JSON object")
    return value


def ticket(value):
    if not isinstance(value, str):
        abort(400, "Expected an approval ticket")
    try:
        return serializer().loads(value, max_age=300)
    except BadData:
        abort(403, "Invalid or expired ticket")


def evidence(eid):
    row = get_db().execute(
        "SELECT * FROM evidence WHERE evidence_id=?", (eid,)
    ).fetchone()
    if row is None:
        abort(404)
    return row


def people():
    return get_db().execute(
        "SELECT u.id, u.username, u.role, k.public_key FROM users u "
        "JOIN user_keys k ON k.user_id=u.id ORDER BY u.id"
    ).fetchall()


def holders():
    users = people()
    result = []
    for role in OFFICIALS:
        matches = [p for p in users if p["role"] == role]
        if len(matches) != 1:
            abort(409, "Expected one seeded official per share-holding role")
        result.append(matches[0])
    return result


def shares_for(eid):
    return get_db().execute(
        "SELECT official_id, sealed_share FROM evidence_shares "
        "WHERE evidence_id=? ORDER BY official_id", (eid,)
    ).fetchall()


def metadata_hash(row):
    data = dict(row)
    data["wrapped_key"] = row["wrapped_key"].hex()
    data["shares"] = [
        (s["official_id"], s["sealed_share"].hex())
        for s in shares_for(row["evidence_id"])
    ]
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def check_state(row):
    db = get_db()
    if not ledger.verify_ledger(db)["ok"]:
        abort(409, "Ledger verification failed")

    for event in reversed(ledger.timeline(db, row["case_id"])):
        payload = event["payload"]
        if (event["action"] in ("upload", "handover")
                and payload.get("evidence_id") == row["evidence_id"]):
            if payload.get("metadata_hash") == metadata_hash(row):
                return
            break
    abort(409, "Evidence metadata failed verification")


def save_shares(eid, officials, sealed):
    get_db().executemany(
        "INSERT INTO evidence_shares (evidence_id, official_id, sealed_share) "
        "VALUES (?, ?, ?)",
        [(eid, p["id"], sealed[p["username"]]) for p in officials],
    )


def signed_event(row, action, extra):
    payload = dict(extra, evidence_id=row["evidence_id"], metadata_hash=metadata_hash(row))
    ledger.append(
        get_db(), action, g.user["username"], key("sign"),
        row["case_id"], payload, commit=False,
    )


def read_storage(row, repair=False):
    try:
        return availability.read_blob(
            current_app.config["STORAGE_DIR"],
            row["evidence_id"],
            json.loads(row["storage_manifest"]),
            repair=repair,
        )
    except (ValueError, OSError):
        abort(409, "Storage verification failed")
@bp.post("")
@role_required("investigator")
def upload():
    if request.headers.get("X-Evidence-Request") != "1":
        abort(400, "Set X-Evidence-Request to 1")

    case = request.form.get("case_id", "").strip()
    file = request.files.get("file")
    if not case or len(case) > 100 or file is None:
        abort(400, "Supply case_id and file")

    name = secure_filename(file.filename or "")
    if not name:
        abort(400, "Supply a filename")

    key("sign")
    officials = holders()
    pairs = [(p["username"], p["public_key"]) for p in officials]
    actor = next(p for p in officials if p["id"] == g.user["id"])
    eid = uuid4().hex
    plain = file.read()

    package = crypto.protect_new_evidence(
        plain, case, actor["username"], actor["public_key"], pairs
    )
    root = Path(current_app.config["STORAGE_DIR"])
    db = get_db()

    try:
        manifest = availability.store_blob(root, eid, package["blob"])
        with db:
            db.execute(
                "INSERT INTO evidence "
                "(evidence_id, case_id, original_name, uploaded_by, custodian_id, "
                "created_at_ms, key_seq, wrapped_key, plaintext_fingerprint, "
                "ciphertext_fingerprint, storage_manifest) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    eid, case, name, actor["id"], actor["id"], int(time.time() * 1000),
                    0, package["wrapped"], json.dumps(integrity.fingerprint(plain)),
                    json.dumps(integrity.fingerprint(package["blob"])),
                    json.dumps(manifest),
                ),
            )
            save_shares(eid, officials, package["sealed_shares"])
            signed_event(evidence(eid), "upload", {})
    except BaseException:
        for i in range(1, 6):
            (root / f"node{i}" / f"{eid}.shard").unlink(missing_ok=True)
        raise

    return jsonify(evidence_id=eid), 201


@bp.post("/<eid>/requests")
@role_required(*ROLES)
def start(eid):
    row = evidence(eid)
    if row["custodian_id"] != g.user["id"]:
        abort(403)
    check_state(row)

    data = body()
    action = data.get("action")
    if action not in ("download", "handover"):
        abort(400, "Choose download or handover")

    receiver = data.get("to") if action == "handover" else None
    if action == "handover" and not any(
        p["username"] == receiver and p["role"] in ROLES and p["id"] != g.user["id"]
        for p in people()
    ):
        abort(400, "Choose another evidence user")

    op = dict(
        kind="request", nonce=uuid4().hex, eid=eid, seq=row["key_seq"],
        actor=g.user["username"], action=action, to=receiver,
    )
    return jsonify(ticket=serializer().dumps(op))


def operation(row, data):
    op = ticket(data.get("ticket"))
    if (op.get("kind") != "request"
            or op["eid"] != row["evidence_id"]
            or op["seq"] != row["key_seq"]):
        abort(409, "Stale or mismatched request")
    return op


def statement(row, op):
    return (
        row["case_id"], op["actor"], op["to"], row["key_seq"] + 1,
        json.loads(row["plaintext_fingerprint"])["sha256"],
    )


@bp.post("/<eid>/approve")
@role_required(*ROLES)
def approve(eid):
    row = evidence(eid)
    data = body()
    op = operation(row, data)
    check_state(row)
    purpose = data.get("as", "official")

    if purpose == "receiver" and op["action"] == "handover" and op["to"] == g.user["username"]:
        value = ledger.sign_handover(key("sign"), *statement(row, op), evidence_id=eid)
    elif purpose == "official":
        sealed = next(
            (s["sealed_share"] for s in shares_for(eid) if s["official_id"] == g.user["id"]),
            None,
        )
        if sealed is None:
            abort(403)
        owner = next(p for p in people() if p["id"] == row["custodian_id"])
        share = crypto.open_share(sealed, key("box"))
        value = crypto.seal_share(share, owner["public_key"]).hex()
    else:
        abort(403)

    approval = dict(kind=purpose, nonce=op["nonce"], user=g.user["username"], value=value)
    return jsonify(approval=serializer().dumps(approval))
@bp.post("/<eid>/complete")
@role_required(*ROLES)
def complete(eid):
    data = body()
    db = get_db()
    tokens = data.get("approvals")
    if not isinstance(tokens, list) or len(tokens) > 4:
        abort(400, "Supply an approvals list")

    with db:
        db.execute("BEGIN IMMEDIATE")
        row = evidence(eid)
        op = operation(row, data)

        if row["custodian_id"] != g.user["id"] or op["actor"] != g.user["username"]:
            abort(403)
        check_state(row)

        shares = {}
        receiver_sig = None
        for token in tokens:
            approval = ticket(token)
            if approval.get("nonce") != op["nonce"]:
                abort(403)
            if approval.get("kind") == "official":
                shares[approval["user"]] = crypto.open_share(
                    bytes.fromhex(approval["value"]), key("box")
                )
            elif approval.get("kind") == "receiver" and approval["user"] == op["to"]:
                receiver_sig = approval["value"]

        if len(shares) < 2:
            abort(403, "Two distinct officials must approve")

        used = db.execute(
            "INSERT OR IGNORE INTO used_evidence_requests (nonce) VALUES (?)",
            (op["nonce"],),
        )
        if not used.rowcount:
            abort(409, "Request already completed")

        parts = list(shares.values())[:2]

        if op["action"] == "download":
            blob, _ = read_storage(row)
            plain = crypto.open_evidence(
                blob, row["wrapped_key"], parts, key("box"),
                row["case_id"], op["actor"], row["key_seq"],
            )
            if not integrity.verify(plain, json.loads(row["plaintext_fingerprint"]))["ok"]:
                abort(409, "Plaintext verification failed")

            signed_event(row, "view", {})
            return send_file(
                io.BytesIO(plain), as_attachment=True,
                download_name=row["original_name"], mimetype="application/octet-stream",
            )

        if receiver_sig is None:
            abort(403, "Receiver must accept")

        officials = holders()
        receiver = next(p for p in people() if p["username"] == op["to"])
        args = statement(row, op)
        package = crypto.handover_evidence(
            row["wrapped_key"], parts, key("box"), row["case_id"],
            op["actor"], row["key_seq"], op["to"], receiver["public_key"],
            [(p["username"], p["public_key"]) for p in officials],
        )

        db.execute(
            "UPDATE evidence SET custodian_id=?, key_seq=?, wrapped_key=? WHERE evidence_id=?",
            (receiver["id"], package["seq"], package["wrapped"], eid),
        )
        db.execute("DELETE FROM evidence_shares WHERE evidence_id=?", (eid,))
        save_shares(eid, officials, package["sealed_shares"])

        payload = {
            "from": op["actor"],
            "to": op["to"],
            "key_seq": package["seq"],
            "sha256": args[-1],
            "sender_sig": ledger.sign_handover(key("sign"), *args, evidence_id=eid),
            "receiver_sig": receiver_sig,
        }
        signed_event(evidence(eid), "handover", payload)

    return jsonify(custodian=op["to"], key_seq=package["seq"])


@bp.post("/<eid>/verify")
@role_required("supervisor")
def verify(eid):
    data = body()
    repair = data.get("repair", False)
    if type(repair) is not bool:
        abort(400, "repair must be true or false")

    db = get_db()
    with db:
        db.execute("BEGIN IMMEDIATE")
        row = evidence(eid)
        check_state(row)
        blob, report = read_storage(row, repair)
        result = integrity.verify(blob, json.loads(row["ciphertext_fingerprint"]))
        return jsonify(ok=result["ok"], integrity=result, storage=report)


@bp.get("/<eid>/timeline")
@role_required(*ROLES)
def timeline(eid):
    row = evidence(eid)
    if row["custodian_id"] != g.user["id"] and g.user["role"] != "supervisor":
        abort(403)
    check_state(row)

    return jsonify([
        event for event in ledger.timeline(get_db(), row["case_id"])
        if event["payload"].get("evidence_id") == eid
    ])