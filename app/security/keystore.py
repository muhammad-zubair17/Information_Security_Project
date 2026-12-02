import threading
import time

# SECURITY: unlocked private keys live ONLY in RAM, with an expiry matching the
# session. Restarting the server wipes them. Never written to disk or the DB.
# Confidentiality | OWASP: Cryptographic Failures.
_keys = {}
_lock = threading.Lock()


def put(uid, private_key, ttl_seconds):
    with _lock:
        _keys[uid] = (private_key, time.time() + ttl_seconds)


def get(uid):
    with _lock:
        item = _keys.get(uid)
        if item is None:
            return None
        if item[1] < time.time():     # expired
            del _keys[uid]
            return None
        return item[0]


def drop(uid):
    with _lock:
        _keys.pop(uid, None)