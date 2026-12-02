"""Ed25519 signing (PyNaCl). Keys are stored encrypted under the user's password,
the same pattern as the encryption keypair in confidentiality.py."""
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from nacl.signing import SigningKey, VerifyKey
from nacl.exceptions import BadSignatureError
from .confidentiality import _kek

_AAD = b"custodylock-signkey-v1"


def generate_sign_keys(password):
    """Return (public_key, encrypted_private_key).
    Integrity | OWASP: Cryptographic Failures."""
    sk = SigningKey.generate()
    salt, nonce = os.urandom(16), os.urandom(12)
    enc = AESGCM(_kek(password, salt)).encrypt(nonce, bytes(sk), _AAD)
    return bytes(sk.verify_key), salt + nonce + enc


def unlock_sign_key(enc_blob, password):
    """Raises InvalidTag on a wrong password. Returns the 32-byte signing seed."""
    salt, nonce, ct = enc_blob[:16], enc_blob[16:28], enc_blob[28:]
    return AESGCM(_kek(password, salt)).decrypt(nonce, ct, _AAD)


def sign(seed, message):
    return SigningKey(seed).sign(message).signature


def verify_sig(public_key, message, signature):
    """True only if `signature` is valid. Never raises on garbage input."""
    try:
        VerifyKey(public_key).verify(message, signature)
        return True
    except (BadSignatureError, ValueError, TypeError):
        return False