"""CustodyLock confidentiality: cascade encryption + Shamir threshold +
custody-bound keys. Only vetted primitives (cryptography, PyNaCl, PyCryptodome);
we invent no cipher, only how they are combined."""
import os
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from nacl.public import PrivateKey, PublicKey, Box, SealedBox
from Crypto.Protocol.SecretSharing import Shamir

_USERKEY_AAD = b"custodylock-userkey-v1"


# ---------------------------------------------------------------- user keypairs
def _kek(password, salt):
    # SECURITY: scrypt is deliberately slow and memory-hard, so a stolen DB cannot
    # be brute-forced cheaply. Confidentiality | OWASP: Cryptographic Failures.
    return Scrypt(salt=salt, length=32, n=2**14, r=8, p=1).derive(password.encode())


def generate_user_keys(password):
    """Return (public_key, encrypted_private_key). The private key is encrypted
    with AES-GCM under a key derived from the user's password."""
    sk = PrivateKey.generate()
    salt, nonce = os.urandom(16), os.urandom(12)
    enc = AESGCM(_kek(password, salt)).encrypt(nonce, bytes(sk), _USERKEY_AAD)
    return bytes(sk.public_key), salt + nonce + enc


def unlock_private_key(enc_blob, password):
    """Raises InvalidTag on a wrong password. Returns the raw 32-byte private key."""
    salt, nonce, ct = enc_blob[:16], enc_blob[16:28], enc_blob[28:]
    return AESGCM(_kek(password, salt)).decrypt(nonce, ct, _USERKEY_AAD)


# ------------------------------------------------------------ Shamir 2-of-3
def split_master(master):
    """32-byte master -> 3 shares; any 2 rebuild it, 1 reveals nothing.
    PyCryptodome's Shamir handles 16 bytes, so we split each half separately.
    Share format: 1 byte index + 32 bytes.
    Confidentiality | OWASP: Broken Access Control (no single person can decrypt)."""
    a = Shamir.split(2, 3, master[:16])
    b = Shamir.split(2, 3, master[16:])
    return [bytes([i]) + sa + sb for (i, sa), (_, sb) in zip(a, b)]


def combine_shares(shares):
    if len({s[0] for s in shares}) < 2:
        raise ValueError("need 2 different shares")
    a = [(s[0], s[1:17]) for s in shares]
    b = [(s[0], s[17:33]) for s in shares]
    return Shamir.combine(a) + Shamir.combine(b)


def seal_share(share, official_pub):
    """Encrypt a share so ONLY that official's private key can read it.
    Confidentiality | OWASP: Cryptographic Failures."""
    return SealedBox(PublicKey(official_pub)).encrypt(share)


def open_share(sealed, official_priv):
    return SealedBox(PrivateKey(official_priv)).decrypt(sealed)


# ------------------------------------------------------------ cascade encryption
def cascade_encrypt(plaintext, aad):
    """AES-256-GCM, then ChaCha20-Poly1305 over the result, with two independent
    random keys. Breaking one algorithm is not enough. The AAD (case ID) is
    authenticated in both layers, so a blob moved to another case fails.
    Confidentiality + Integrity | OWASP: Cryptographic Failures."""
    k_aes, k_cc = os.urandom(32), os.urandom(32)
    n1, n2 = os.urandom(12), os.urandom(12)
    inner = n1 + AESGCM(k_aes).encrypt(n1, plaintext, aad)
    outer = n2 + ChaCha20Poly1305(k_cc).encrypt(n2, inner, aad)
    return outer, k_aes + k_cc


def cascade_decrypt(blob, dek, aad):
    k_aes, k_cc = dek[:32], dek[32:]
    inner = ChaCha20Poly1305(k_cc).decrypt(blob[:12], blob[12:], aad)
    return AESGCM(k_aes).decrypt(inner[:12], inner[12:], aad)


# ------------------------------------------------------- custody-bound key wrap
def _wrap_key(master, dh_secret, case_id, custodian, seq):
    # SECURITY: the wrapping key depends on the master secret (2 shares), the
    # custodian's own key (via Diffie-Hellman) and the case ID. Change any one
    # and the key is different. Confidentiality | OWASP: Broken Access Control.
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=case_id.encode(),
                info=f"custodylock-wrap-v1|{custodian}|{seq}".encode()
                ).derive(master + dh_secret)


def _wrap_aad(case_id, custodian, seq):
    return f"{case_id}|{custodian}|{seq}".encode()


def wrap_for_custodian(dek, master, case_id, custodian, custodian_pub, seq):
    """Needs only the custodian's PUBLIC key, so we can wrap for someone who is
    not logged in. Output: ephemeral_pub(32) + nonce(12) + ciphertext."""
    eph = PrivateKey.generate()
    dh = Box(eph, PublicKey(custodian_pub)).shared_key()
    nonce = os.urandom(12)
    ct = AESGCM(_wrap_key(master, dh, case_id, custodian, seq)).encrypt(
        nonce, dek, _wrap_aad(case_id, custodian, seq))
    return bytes(eph.public_key) + nonce + ct


def unwrap_for_custodian(wrapped, master, custodian_priv, case_id, custodian, seq):
    eph_pub, nonce, ct = wrapped[:32], wrapped[32:44], wrapped[44:]
    dh = Box(PrivateKey(custodian_priv), PublicKey(eph_pub)).shared_key()
    return AESGCM(_wrap_key(master, dh, case_id, custodian, seq)).decrypt(
        nonce, ct, _wrap_aad(case_id, custodian, seq))


def _seal_all(master, officials):
    # officials = [(name, public_key)] x 3, one share each
    return {name: seal_share(share, pub)
            for (name, pub), share in zip(officials, split_master(master))}


# --------------------------------------------------------------- public API
def protect_new_evidence(plaintext, case_id, custodian, custodian_pub, officials):
    """Encrypt on upload. Returns blob (store in shards), wrapped key, seq and
    the sealed shares (one per official)."""
    blob, dek = cascade_encrypt(plaintext, case_id.encode())
    master = os.urandom(32)
    return {"blob": blob,
            "wrapped": wrap_for_custodian(dek, master, case_id, custodian, custodian_pub, 0),
            "seq": 0,
            "sealed_shares": _seal_all(master, officials)}


def open_evidence(blob, wrapped, shares, custodian_priv, case_id, custodian, seq):
    """Needs 2 shares AND the current custodian's private key."""
    master = combine_shares(shares)
    dek = unwrap_for_custodian(wrapped, master, custodian_priv, case_id, custodian, seq)
    return cascade_decrypt(blob, dek, case_id.encode())


def handover_evidence(wrapped, shares, cur_priv, case_id, cur, seq, nxt, nxt_pub, officials):
    """Re-wrap for the next custodian under a NEW master secret with NEW shares.
    The file ciphertext never changes. The previous holder's key and every old
    share become useless. Confidentiality | OWASP: Broken Access Control."""
    dek = unwrap_for_custodian(wrapped, combine_shares(shares), cur_priv, case_id, cur, seq)
    new_master = os.urandom(32)
    return {"wrapped": wrap_for_custodian(dek, new_master, case_id, nxt, nxt_pub, seq + 1),
            "seq": seq + 1,
            "sealed_shares": _seal_all(new_master, officials)}