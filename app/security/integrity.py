"""CustodyLock integrity: Merkle chunk tree + dual-family hashing.
Only hashlib (vetted). We invent no hash, only how hashes are combined."""
import hashlib
import hmac

CHUNK_SIZE = 64 * 1024  # 64 KiB per chunk


# ---------------------------------------------------------------- tree basics
def _leaf(data):
    # SECURITY: 0x00 prefix for leaves, 0x01 for inner nodes (domain separation).
    # Stops an inner node being presented as a leaf (second-preimage attack).
    # Integrity | OWASP: Software and Data Integrity Failures.
    return hashlib.sha256(b"\x00" + data).digest()


def _node(left, right):
    return hashlib.sha256(b"\x01" + left + right).digest()


def split_chunks(data, size=CHUNK_SIZE):
    return [data[i:i + size] for i in range(0, len(data), size)] or [b""]


def merkle_levels(leaves):
    """leaves = list of leaf hashes (bytes). Returns every level, root last.
    An unpaired node is promoted unchanged (NOT duplicated), which avoids the
    duplicate-leaf ambiguity found in some Bitcoin-style trees."""
    levels = [list(leaves)]
    while len(levels[-1]) > 1:
        cur, nxt = levels[-1], []
        for i in range(0, len(cur), 2):
            nxt.append(_node(cur[i], cur[i + 1]) if i + 1 < len(cur) else cur[i])
        levels.append(nxt)
    return levels


def merkle_root(leaves):
    return merkle_levels(leaves)[-1][0]


def merkle_proof(leaves, index):
    """Sibling hashes from a leaf up to the root: proves one item is in the tree
    without revealing the rest. Integrity | OWASP: Software and Data Integrity Failures."""
    proof, i = [], index
    for level in merkle_levels(leaves)[:-1]:
        sib = i ^ 1
        if sib < len(level):
            proof.append(("L" if sib < i else "R", level[sib].hex()))
        i //= 2
    return proof


def verify_proof(leaf, proof, root):
    h = leaf
    for side, sib_hex in proof:
        sib = bytes.fromhex(sib_hex)
        h = _node(sib, h) if side == "L" else _node(h, sib)
    return hmac.compare_digest(h, root)


# ------------------------------------------------------------- fingerprinting
def fingerprint(data, chunk_size=CHUNK_SIZE):
    """Dual-family fingerprint: SHA-256 and SHA3-512 over the whole file, plus a
    Merkle tree over its chunks. If one hash family is ever broken, the other
    still catches the change. Integrity | OWASP: Cryptographic Failures."""
    chunks = split_chunks(data, chunk_size)
    leaves = [_leaf(c) for c in chunks]
    return {
        "size": len(data),
        "chunk_size": chunk_size,
        "chunk_count": len(chunks),
        "sha256": hashlib.sha256(data).hexdigest(),
        "sha3_512": hashlib.sha3_512(data).hexdigest(),
        "leaves": [l.hex() for l in leaves],
        "merkle_root": merkle_root(leaves).hex(),
    }


def _eq(a, b):
    # SECURITY: constant-time compare, so response timing leaks nothing about
    # how many leading characters matched. Integrity | OWASP: Cryptographic Failures.
    return hmac.compare_digest(str(a).encode(), str(b).encode())


def verify(data, fp):
    """Compare data against a stored fingerprint.
    Returns a dict; `bad_chunks` lists the exact chunk indexes that changed or
    are missing/extra. Never raises on a malformed fingerprint."""
    res = {"ok": False, "size_ok": False, "sha256_ok": False, "sha3_512_ok": False,
           "root_ok": False, "fingerprint_consistent": False, "bad_chunks": []}
    try:
        stored_leaves = [bytes.fromhex(x) for x in fp["leaves"]]
        # The stored fingerprint must itself be self-consistent (leaves -> root).
        # Integrity | OWASP: Software and Data Integrity Failures.
        res["fingerprint_consistent"] = _eq(merkle_root(stored_leaves).hex(), fp["merkle_root"])
        now = fingerprint(data, fp["chunk_size"])
        res["size_ok"] = fp["size"] == now["size"]
        res["sha256_ok"] = _eq(now["sha256"], fp["sha256"])
        res["sha3_512_ok"] = _eq(now["sha3_512"], fp["sha3_512"])
        res["root_ok"] = _eq(now["merkle_root"], fp["merkle_root"])
        for i in range(max(len(fp["leaves"]), len(now["leaves"]))):
            a = fp["leaves"][i] if i < len(fp["leaves"]) else None
            b = now["leaves"][i] if i < len(now["leaves"]) else None
            if a is None or b is None or not _eq(a, b):
                res["bad_chunks"].append(i)
    except (KeyError, TypeError, ValueError):
        return res  # malformed fingerprint counts as a failed check
    res["ok"] = (res["size_ok"] and res["sha256_ok"] and res["sha3_512_ok"]
                 and res["root_ok"] and res["fingerprint_consistent"]
                 and not res["bad_chunks"])
    return res


def describe(res):
    """Human-readable line for the security console."""
    if res["ok"]:
        return "Intact"
    parts = []
    if not res["fingerprint_consistent"]:
        parts.append("stored fingerprint was altered or malformed")
    if res["bad_chunks"]:
        parts.append("changed or missing chunks: " + ", ".join(map(str, res["bad_chunks"])))
    if not res["size_ok"]:
        parts.append("size differs")
    if not res["sha256_ok"]:
        parts.append("SHA-256 mismatch")
    if not res["sha3_512_ok"]:
        parts.append("SHA3-512 mismatch")
    return "; ".join(parts) or "mismatch"