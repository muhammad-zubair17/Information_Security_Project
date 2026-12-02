import itertools
import tempfile
from pathlib import Path

from app.security.availability import read_blob, store_blob


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    blob = bytes(range(256)) * 4 + b"end"
    paths = [root / f"node{i}" / "test.shard" for i in range(1, 6)]
    manifest = store_blob(root, "test", blob)
    assert read_blob(root, "test", manifest) == (
        blob, {"damaged_nodes": [], "repaired_nodes": []})
    for first, second in itertools.combinations(range(5), 2):
        paths[first].unlink()
        paths[second].write_bytes(b"bad shard")
        result, report = read_blob(root, "test", manifest, repair=True)
        nodes = [first + 1, second + 1]
        assert result == blob and report == {"damaged_nodes": nodes, "repaired_nodes": nodes}
        assert read_blob(root, "test", manifest)[1]["damaged_nodes"] == []
    print("PASS - recovery and repair for every pair of missing or corrupt shards")

    for path in paths[:3]:
        path.unlink()
    try:
        read_blob(root, "test", manifest, repair=True)
    except ValueError as error:
        assert str(error) == "fewer than three valid shards"
    else:
        raise AssertionError("read accepted fewer than three valid shards")
    assert all(not path.exists() for path in paths[:3])
    print("PASS - three lost shards are reported without writing repairs")

    empty = store_blob(root, "empty", b"")
    (root / "node1" / "empty.shard").unlink()
    assert read_blob(root, "empty", empty, repair=True)[0] == b""
    print("PASS - empty ciphertext round trip and repair")
