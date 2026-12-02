from flask import Blueprint, abort, g, jsonify, render_template, request

from ..auth import role_required
from ..db import get_db
from ..security import integrity, ledger
from .evidence import ROLES, body, check_state, evidence, operation, read_storage

import json
from werkzeug.exceptions import Conflict


bp = Blueprint("dashboard", __name__)


@bp.get("/")
def home():
    return render_template("dashboard.html")


@bp.get("/dashboard/items")
@role_required(*ROLES)
def items():
    sql = """
        SELECT e.evidence_id, e.case_id, e.original_name, e.key_seq,
               u.username AS custodian
        FROM evidence e
        JOIN users u ON u.id = e.custodian_id
    """
    params = ()
    if g.user["role"] != "supervisor":
        sql += " WHERE e.custodian_id = ?"
        params = (g.user["id"],)

    rows = get_db().execute(sql + " ORDER BY e.created_at_ms DESC", params)
    return jsonify([dict(row) for row in rows])


@bp.get("/dashboard/events")
@role_required("supervisor", "admin")
def events():
    rows = get_db().execute("""
        SELECT id, ts, kind, severity, username, message
        FROM events ORDER BY id DESC LIMIT 50
    """)
    return jsonify([dict(row) for row in rows])


@bp.post("/dashboard/request-preview")
@role_required(*ROLES)
def request_preview():
    data = body()
    eid = data.get("evidence_id")
    if not isinstance(eid, str):
        abort(400, "Supply an evidence ID")

    row = evidence(eid)
    op = operation(row, data)
    check_state(row)
    holder = get_db().execute(
        "SELECT 1 FROM evidence_shares WHERE evidence_id=? AND official_id=?",
        (eid, g.user["id"]),
    ).fetchone()
    is_receiver = op["action"] == "handover" and op["to"] == g.user["username"]
    if holder is None and not is_receiver:
        abort(403)

    return jsonify(
        evidence_id=eid,
        filename=row["original_name"],
        case_id=row["case_id"],
        action=op["action"],
        requested_by=op["actor"],
        receiver=op["to"],
        can_approve=holder is not None,
        can_accept=is_receiver,
    )


@bp.post("/dashboard/verify")
@role_required("supervisor")
def verify_all():
    body()
    db = get_db()
    with db:
        db.execute("BEGIN")
        chain = ledger.verify_ledger(db)
        report = []
        if chain["ok"]:
            rows = db.execute("SELECT * FROM evidence ORDER BY created_at_ms").fetchall()

            # Include uploads whose database record has disappeared.
            ids = {row["evidence_id"] for row in rows}
            for entry in db.execute("SELECT payload FROM ledger WHERE action='upload'"):
                eid = json.loads(entry["payload"]).get("evidence_id")
                if eid and eid not in ids:
                    report.append({"evidence_id": eid, "ok": False,
                                   "error": "Evidence record missing"})

            for row in rows:
                try:
                    check_state(row)
                    blob, storage = read_storage(row)
                    result = integrity.verify(blob, json.loads(row["ciphertext_fingerprint"]))
                    report.append({
                        "evidence_id": row["evidence_id"],
                        "ok": result["ok"] and not storage["damaged_nodes"],
                        "damaged_nodes": storage["damaged_nodes"],
                        "bad_chunks": result["bad_chunks"],
                    })
                except Conflict as error:
                    report.append({"evidence_id": row["evidence_id"],
                                   "ok": False, "error": error.description})

    return jsonify(ok=chain["ok"] and all(item["ok"] for item in report),
                   ledger=chain, evidence=report)