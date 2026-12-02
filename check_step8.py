import io
import tempfile
from pathlib import Path

from app import create_app
from app.db import get_db
from app.seed import DEMO_USERS, seed_users


def run(root):
    app = create_app({
        "TESTING": True,
        "DATABASE": str(root / "test.db"),
        "STORAGE_DIR": str(root / "storage"),
        "SECURE_MODE": True,
    })
    passwords = {name: "test-" + name for name in DEMO_USERS}
    seed_users(app, passwords)

    guest = app.test_client()
    assert guest.get("/").status_code == 200
    assert guest.get("/static/dashboard.js").status_code == 200
    assert guest.get("/static/dashboard.css").status_code == 200
    assert guest.get("/dashboard/items").status_code == 401

    def login(name):
        client = app.test_client()
        response = client.post("/login", json={
            "username": name, "password": passwords[name],
        })
        assert response.status_code == 200, response.data
        return client

    owner = login("investigator1")
    supervisor = login("supervisor1")
    analyst = login("analyst1")
    admin = login("admin1")

    upload = owner.post(
        "/evidence",
        headers={"X-Evidence-Request": "1"},
        data={"case_id": "CASE-8", "file": (io.BytesIO(b"dashboard test"), "test.txt")},
    )
    assert upload.status_code == 201, upload.data
    eid = upload.json["evidence_id"]

    assert owner.get("/dashboard/items").json[0]["evidence_id"] == eid
    assert supervisor.get("/dashboard/items").json[0]["evidence_id"] == eid
    assert analyst.get("/dashboard/items").json == []
    assert admin.get("/dashboard/items").status_code == 403
    assert admin.get("/dashboard/events").status_code == 200
    assert owner.get("/dashboard/events").status_code == 403
    print("PASS - dashboard assets, evidence visibility and console roles")

    op = owner.post(f"/evidence/{eid}/requests", json={
        "action": "handover", "to": "analyst1",
    })
    packet = {"evidence_id": eid, "ticket": op.json["ticket"]}
    official = supervisor.post("/dashboard/request-preview", json=packet)
    receiver = analyst.post("/dashboard/request-preview", json=packet)
    assert official.json["can_approve"] and not official.json["can_accept"]
    assert receiver.json["can_accept"] and not receiver.json["can_approve"]
    assert receiver.json["filename"] == "test.txt"
    print("PASS - request preview identifies the file, official and receiver")

    def verify():
        response = supervisor.post("/dashboard/verify", json={})
        assert response.status_code == 200, response.data
        return response.json

    assert verify()["ok"]
    assert analyst.post("/dashboard/verify", json={}).status_code == 403
    shard = root / "storage" / "node3" / f"{eid}.shard"
    shard.unlink()
    report = verify()
    assert not report["ok"] and report["evidence"][0]["damaged_nodes"] == [3]
    repair = supervisor.post(f"/evidence/{eid}/verify", json={"repair": True})
    assert repair.json["storage"]["repaired_nodes"] == [3]
    assert verify()["ok"]
    print("PASS - verify everything detects a lost shard and confirms repair")

    with app.app_context():
        db = get_db()
        db.execute("DELETE FROM evidence_shares WHERE evidence_id=?", (eid,))
        db.execute("DELETE FROM evidence WHERE evidence_id=?", (eid,))
        db.commit()
    report = verify()
    assert not report["ok"] and report["evidence"][0]["error"] == "Evidence record missing"
    print("PASS - signed upload reveals a missing evidence record")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp))