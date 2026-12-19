import sqlite3
import tempfile
from pathlib import Path

from cryptography.exceptions import InvalidTag

from crypto import CIPHERS, decrypt_value, encrypt_value, normalize, row_aad
from db import SCHEMA
from report import emit

def experiment_nonce(cfg):
    key = cfg["enc_key"]
    nonce = b"\x00" * 12
    aad = row_aad(1)
    p1 = b"user000001@example.com"
    p2 = b"user000002@example.com"
    xor_plain = bytes(a ^ b for a, b in zip(p1, p2))
    rows = []
    for mode, label in [("gcm", "AES-256-GCM"), ("siv", "AES-256-GCM-SIV")]:
        cipher = CIPHERS[mode](key)
        c1 = cipher.encrypt(nonce, p1, aad)
        c2 = cipher.encrypt(nonce, p2, aad)
        # Exclude the 16-byte tag and compare only the ciphertext body.
        xor_ct = bytes(a ^ b for a, b in zip(c1[: len(p1)], c2[: len(p2)]))
        recovered = bytes(a ^ b for a, b in zip(p1, xor_ct))
        rows.append(
            {
                "cipher": label,
                "xor_leak": xor_ct == xor_plain,
                "recovered_other_plaintext": recovered == p2,
                "decrypt_ok": (
                    cipher.decrypt(nonce, c1, aad) == p1
                    and cipher.decrypt(nonce, c2, aad) == p2
                ),
            }
        )
    emit(
        cfg,
        "nonce_reuse.csv",
        "Nonce reuse simulation (same key and nonce, two plaintexts)",
        rows,
    )

def experiment_swap(cfg):
    rows = []
    with tempfile.TemporaryDirectory(prefix="blindindex_") as tmp:
        for mode, label in [("gcm", "AES-256-GCM"), ("siv", "AES-256-GCM-SIV")]:
            path = Path(tmp) / f"swap_{mode}.sqlite"
            conn = sqlite3.connect(path)
            conn.executescript(SCHEMA)
            for row_id in (1, 2):
                value = normalize(f"user{row_id:06d}@example.com").encode()
                nonce, ciphertext = encrypt_value(
                    mode, cfg["enc_key"], value, row_aad(row_id)
                )
                conn.execute(
                    "INSERT INTO records (id, nonce, data, idx) VALUES (?, ?, ?, ?)",
                    (row_id, nonce, ciphertext, row_id),
                )
            conn.commit()
            data = {
                row_id: conn.execute(
                    "SELECT nonce, data FROM records WHERE id = ?", (row_id,)
                ).fetchone()
                for row_id in (1, 2)
            }

            try:
                decrypt_value(
                    mode, cfg["enc_key"], data[1][0], data[1][1], row_aad(1)
                )
                original_ok = True
            except InvalidTag:
                original_ok = False

            conn.execute(
                "UPDATE records SET nonce = ?, data = ? WHERE id = 1", data[2]
            )
            conn.execute(
                "UPDATE records SET nonce = ?, data = ? WHERE id = 2", data[1]
            )
            conn.commit()

            swap_detected = True
            for row_id in (1, 2):
                nonce, ciphertext = conn.execute(
                    "SELECT nonce, data FROM records WHERE id = ?", (row_id,)
                ).fetchone()
                try:
                    decrypt_value(
                        mode, cfg["enc_key"], nonce, ciphertext, row_aad(row_id)
                    )
                    swap_detected = False
                except InvalidTag:
                    pass
            conn.close()
            rows.append(
                {
                    "cipher": label,
                    "original_decrypt_ok": original_ok,
                    "swap_detected": swap_detected,
                }
            )
    emit(
        cfg,
        "row_swap.csv",
        "Row swap test (ciphertext and nonce moved between row ids)",
        rows,
    )
