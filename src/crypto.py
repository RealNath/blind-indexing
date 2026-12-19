import hashlib
import hmac
import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESGCMSIV
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

CIPHERS = {"gcm": AESGCM, "siv": AESGCMSIV}

# Derive independent subkeys for encryption, blind index, and Argon2 salt.
def derive_keys(master):
    def sub(info, length=32):
        return HKDF(
            algorithm=hashes.SHA256(), length=length, salt=None, info=info
        ).derive(master)

    return (
        sub(b"blind-index/enc"),
        sub(b"blind-index/idx"),
        sub(b"blind-index/salt", 16),
    )

# Lowercase and strip all whitespace so equal values index identically.
def normalize(value):
    return "".join(value.lower().split())

# Return the top `bits` bits of HMAC-SHA256 or Argon2id output as an integer.
def blind_index(kind, value, cfg, bits):
    data = normalize(value).encode()
    if kind == "hmac":
        digest = hmac.new(cfg["idx_key"], data, hashlib.sha256).digest()
    else:
        kdf = Argon2id(
            salt=cfg["salt"],
            length=32,
            iterations=cfg["argon"]["time_cost"],
            lanes=cfg["argon"]["lanes"],
            memory_cost=cfg["argon"]["memory_cost"],
        )
        digest = kdf.derive(data)
    return int.from_bytes(digest, "big") >> (256 - bits)

def encrypt_value(mode, key, plaintext, aad):
    nonce = secrets.token_bytes(12)
    return nonce, CIPHERS[mode](key).encrypt(nonce, plaintext, aad)

def decrypt_value(mode, key, nonce, ciphertext, aad):
    return CIPHERS[mode](key).decrypt(nonce, ciphertext, aad)

# Bind each ciphertext to its row id so swapped rows fail authentication.
def row_aad(row_id):
    return f"records:{row_id}:value".encode()
