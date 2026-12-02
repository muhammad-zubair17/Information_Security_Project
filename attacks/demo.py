import tempfile
from pathlib import Path

from app import create_app
from app.security import availability, integrity, throttle


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def show_rate_limit(root, secure):
    mode = "ON" if secure else "OFF"
    directory = root / mode
    throttle.reset()

    app = create_app({
        "TESTING": True,
        "SECURE_MODE": secure,
        "DATABASE": str(directory / "demo.db"),
        "STORAGE_DIR": str(directory / "storage"),
        "GLOBAL_LIMIT": 2,
    })

    with app.test_client() as client:
        codes = [client.get("/health").status_code for _ in range(3)]

    expected = [200, 200, 429] if secure else [200, 200, 200]
    require(codes == expected, f"Expected {expected}, received {codes}")
    print(f"SECURE_MODE {mode:3} | Three health requests | {codes}")


def show_integrity():
    original = b"A" * integrity.CHUNK_SIZE + b"B" * integrity.CHUNK_SIZE
    fingerprint = integrity.fingerprint(original)

    changed = bytearray(original)
    changed[integrity.CHUNK_SIZE + 4] ^= 1
    report = integrity.verify(bytes(changed), fingerprint)

    require(not report["ok"], "Changed evidence passed verification")
    require(report["bad_chunks"] == [1], "Wrong chunk identified")
    print(f"Integrity       | One byte changed       | Bad chunk: {report['bad_chunks'][0]}")


def show_recovery(root):
    storage = root / "recovery"
    evidence_id = "demo-item"
    sample = b"sample ciphertext for storage demonstration" * 100
    manifest = availability.store_blob(storage, evidence_id, sample)

    for node in (2, 5):
        (storage / f"node{node}" / f"{evidence_id}.shard").unlink()

    recovered, report = availability.read_blob(
        storage, evidence_id, manifest, repair=True
    )
    require(recovered == sample, "Recovered bytes differ from the original")
    require(report["repaired_nodes"] == [2, 5], "Expected nodes 2 and 5 to be repaired")

    _, after = availability.read_blob(storage, evidence_id, manifest)
    require(after["damaged_nodes"] == [], "Storage still has damaged nodes")
    print("Availability    | Nodes 2 and 5 removed  | Both repaired; all five verified")


def main():
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        show_rate_limit(root, secure=False)
        show_rate_limit(root, secure=True)
        show_integrity()
        show_recovery(root)

    print("PASS - all demo outcomes matched")


if __name__ == "__main__":
    main()