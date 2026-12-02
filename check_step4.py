import copy
import os
from app.security.integrity import (
    fingerprint, verify, describe, merkle_root, merkle_proof, verify_proof,
    split_chunks, _leaf, CHUNK_SIZE)


def check(name, cond):
    print("PASS" if cond else "FAIL", "-", name)


def tamper(d, *chunks):
    b = bytearray(d)
    for i in chunks:
        b[i * CHUNK_SIZE + 5] ^= 1      # flip one bit inside chunk i
    return bytes(b)


data = os.urandom(200_000)               # 4 chunks of 64 KiB
fp = fingerprint(data)
check("fingerprint is deterministic", fp == fingerprint(data))
check("200 KB splits into 4 chunks", fp["chunk_count"] == 4)
check("untouched file verifies", verify(data, fp)["ok"])

r = verify(tamper(data, 2), fp)
print("      console text:", describe(r))
check("1-bit change detected", not r["ok"])
check("names exactly chunk 2", r["bad_chunks"] == [2])
check("both hash families flag it", not r["sha256_ok"] and not r["sha3_512_ok"])
check("two edits found: chunks 0 and 3", verify(tamper(data, 0, 3), fp)["bad_chunks"] == [0, 3])

r = verify(data[:150_000], fp)
check("truncation detected, missing chunk reported", not r["ok"] and not r["size_ok"] and 3 in r["bad_chunks"])
check("appended byte detected", not verify(data + b"x", fp)["ok"])

fp0 = fingerprint(b"")
check("empty file works", verify(b"", fp0)["ok"] and fp0["chunk_count"] == 1)

forged = copy.deepcopy(fp)
forged["leaves"][1] = "00" * 32
r = verify(data, forged)
check("edited stored fingerprint caught", not r["ok"] and not r["fingerprint_consistent"])
check("malformed fingerprint does not crash", not verify(data, {"leaves": ["zz"]})["ok"])

# Pretend SHA-256 is broken: the attacker makes SHA-256 and the tree match the
# tampered file. SHA3-512 still catches it.
bad = tamper(data, 1)
fake = fingerprint(bad)
fake["sha3_512"] = fp["sha3_512"]
r = verify(bad, fake)
check("SHA-256 collision alone is not enough (SHA3-512 catches it)",
      not r["ok"] and r["sha256_ok"] and not r["sha3_512_ok"])

# Merkle proofs, including odd leaf counts
for n in (1, 2, 3, 4, 5, 7, 8):
    lv = [_leaf(bytes([i])) for i in range(n)]
    root = merkle_root(lv)
    assert all(verify_proof(lv[i], merkle_proof(lv, i), root) for i in range(n))
check("proofs valid for every leaf (1 to 8 leaves)", True)
lv = [_leaf(c) for c in split_chunks(data)]
root = merkle_root(lv)
check("proof for the wrong chunk fails", not verify_proof(lv[1], merkle_proof(lv, 0), root))

two = [_leaf(b"a"), _leaf(b"b")]
check("inner node cannot pose as a leaf (domain separation)",
      merkle_root([_leaf(two[0] + two[1])]) != merkle_root(two))