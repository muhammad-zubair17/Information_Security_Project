import threading
import time

# SECURITY: unlocked private keys live ONLY in RAM, with an expiry matching the
# session. kind "box" = encryption key, kind "sign" = signing key. Restarting the
# server wipes them. Confidentiality | OWASP: Cryptographic Failures.
_keys = {}
_lock = threading.Lock()


def put(uid, private_key, ttl_seconds, kind="box"):
    with _lock:
        _keys[(uid, kind)] = (private_key, time.time() + ttl_seconds)


def get(uid, kind="box"):
    with _lock:
        item = _keys.get((uid, kind))
        if item is None:
            return None
        if item[1] < time.time():     # expired
            del _keys[(uid, kind)]
            return None
        return item[0]


def drop(uid):
    with _lock:
        for k in [k for k in _keys if k[0] == uid]:
            del _keys[k]