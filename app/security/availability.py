"""Systematic Reed-Solomon storage across five local node directories."""
import hashlib
import os
import re
import tempfile
from pathlib import Path

from reedsolo import RSCodec

DATA_SHARDS = 3
TOTAL_SHARDS = 5
_CODEC = RSCodec(TOTAL_SHARDS - DATA_SHARDS)
_ID = re.compile(r"[A-Za-z0-9_-]{1,80}")


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _paths(storage_dir, evidence_id):
    if not isinstance(evidence_id, str) or not _ID.fullmatch(evidence_id):
        raise ValueError("invalid evidence ID")
    root = Path(storage_dir)
    return [root / f"node{i}" / f"{evidence_id}.shard"
            for i in range(1, TOTAL_SHARDS + 1)]


def _basis(index, width, value=1):
    vector = bytearray(width)
    vector[index] = value
    return vector


# A stripe operation is linear. Derive its byte lookup tables with reedsolo,
# then apply those tables to entire shards using bytes.translate.
_ENCODE_TABLES = [
    [bytes(_CODEC.encode(_basis(i, DATA_SHARDS, value))[j]
           for value in range(256)) for i in range(DATA_SHARDS)]
    for j in range(DATA_SHARDS, TOTAL_SHARDS)
]


def _combine(shards, tables):
    result = 0
    for shard, table in zip(shards, tables):
        result ^= int.from_bytes(shard.translate(table), "big")
    return result.to_bytes(len(shards[0]), "big")


def _encode(blob):
    width = (len(blob) + DATA_SHARDS - 1) // DATA_SHARDS
    padded = blob.ljust(width * DATA_SHARDS, b"\0")
    data = [padded[i * width:(i + 1) * width] for i in range(DATA_SHARDS)]
    return data + [_combine(data, tables) for tables in _ENCODE_TABLES]


def _recover(shards):
    available = [i for i, shard in enumerate(shards) if shard is not None][:DATA_SHARDS]
    erased = [i for i in range(TOTAL_SHARDS) if i not in available]
    sources = [shards[i] for i in available]
    columns = [
        [_CODEC.decode(_basis(i, TOTAL_SHARDS, value), erase_pos=erased,
                       only_erasures=True)[0] for value in range(256)]
        for i in available
    ]
    return b"".join(
        _combine(sources, [bytes(vector[j] for vector in column) for column in columns])
        for j in range(DATA_SHARDS)
    )


def _write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        temp_path = Path(temp.name)
    try:
        temp_path.write_bytes(data)
        os.replace(temp_path, path)
    finally:
        temp_path.unlink(missing_ok=True)


def store_blob(storage_dir, evidence_id, blob):
    """Store ciphertext and return the manifest the caller must persist separately."""
    paths = _paths(storage_dir, evidence_id)
    shards = _encode(blob)
    for path, shard in zip(paths, shards):
        _write(path, shard)
    return {"size": len(blob), "sha256": _digest(blob),
            "shard_sha256": [_digest(shard) for shard in shards]}


def read_blob(storage_dir, evidence_id, manifest, *, repair=False):
    """Verify and reconstruct ciphertext. Optionally replace missing or bad shards."""
    paths = _paths(storage_dir, evidence_id)
    size = manifest["size"]
    hashes = manifest["shard_sha256"]
    if type(size) is not int or size < 0 or len(hashes) != TOTAL_SHARDS:
        raise ValueError("invalid storage manifest")

    width = (size + DATA_SHARDS - 1) // DATA_SHARDS
    shards = []
    for path, expected in zip(paths, hashes):
        try:
            shard = path.read_bytes()
        except OSError:
            shard = None
        if shard is not None and (len(shard) != width or _digest(shard) != expected):
            shard = None
        shards.append(shard)

    damaged = [i for i, shard in enumerate(shards) if shard is None]
    if len(damaged) > TOTAL_SHARDS - DATA_SHARDS:
        raise ValueError("fewer than three valid shards")

    if any(shard is None for shard in shards[:DATA_SHARDS]):
        blob = _recover(shards)[:size]
    else:
        blob = b"".join(shards[:DATA_SHARDS])[:size]
    if _digest(blob) != manifest["sha256"]:
        raise ValueError("reconstructed blob failed verification")

    restored = []
    if repair and damaged:
        complete = _encode(blob)
        if [_digest(shard) for shard in complete] != hashes:
            raise ValueError("manifest does not match reconstructed shards")
        for i in damaged:
            _write(paths[i], complete[i])
            restored.append(i + 1)

    return blob, {"damaged_nodes": [i + 1 for i in damaged], "repaired_nodes": restored}
