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
    passwords = {name: "temporary-" + name for name in DEMO_USERS}
    seed_users(app, passwords)

    clients = {}
    for name in DEMO_USERS:
        client = app.test_client()
        response = client.post("/login", json={
            "username": name, "password": passwords[name],
        })
        assert response.status_code == 200, response.data
        clients[name] = client

    owner = clients["investigator1"]
    supervisor = clients["supervisor1"]
    analyst = clients["analyst1"]

    contents = b"Evidence Locker integration check" * 5000
    upload = owner.post(
        "/evidence",
        headers={"X-Evidence-Request": "1"},
        data={"case_id": "CASE-7", "file": (io.BytesIO(contents), "sample.bin")},
    )
    assert upload.status_code == 201, upload.data
    eid = upload.json["evidence_id"]
    url = "/evidence/" + eid
    assert clients["admin1"].get(url + "/timeline").status_code == 403

    def start(client, action, to=None):
        response = client.post(url + "/requests", json={"action": action, "to": to})
        assert response.status_code == 200, response.data
        return response.json["ticket"]

    def approve(client, request_ticket, purpose="official"):
        response = client.post(
            url + "/approve", json={"ticket": request_ticket, "as": purpose}
        )
        assert response.status_code == 200, response.data
        return response.json["approval"]

    def finish(client, request_ticket, approvals):
        return client.post(
            url + "/complete", json={"ticket": request_ticket, "approvals": approvals}
        )

    # Download requires two different officials. A completed request cannot be reused.
    t = start(owner, "download")
    one = approve(owner, t)
    assert finish(owner, t, [one, one]).status_code == 403
    approvals = [one, approve(supervisor, t)]
    assert finish(owner, t, approvals).data == contents
    assert finish(owner, t, approvals).status_code == 409

    # Handover also requires the receiver to accept.
    t = start(owner, "handover", "analyst1")
    approvals = [approve(owner, t), approve(supervisor, t)]
    assert finish(owner, t, approvals).status_code == 403
    acceptance = approve(analyst, t, "receiver")
    assert finish(owner, t, approvals + [acceptance]).status_code == 200

    # Only the new custodian can now initiate a download.
    assert owner.post(url + "/requests", json={"action": "download"}).status_code == 403
    t = start(analyst, "download")
    approvals = [approve(owner, t), approve(supervisor, t)]
    assert finish(analyst, t, approvals).data == contents

    # Remove one temporary shard and repair it through the route.
    shard = root / "storage" / "node2" / (eid + ".shard")
    shard.unlink()
    result = supervisor.post(url + "/verify", json={"repair": True})
    assert result.status_code == 200, result.data
    assert result.json["ok"] and result.json["storage"]["repaired_nodes"] == [2]
    assert shard.is_file()

    events = analyst.get(url + "/timeline").json
    assert [e["action"] for e in events] == ["upload", "view", "handover", "view"]

    # A change to stored metadata must fail verification.
    with app.app_context():
        db = get_db()
        db.execute("UPDATE evidence SET original_name='changed.bin'")
        db.commit()
    assert supervisor.post(url + "/verify", json={}).status_code == 409

    print("PASS - Step 7 upload, approvals, download, handover, repair, timeline and tamper detection")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp))