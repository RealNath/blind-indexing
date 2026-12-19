import random
import sqlite3
import time

from cryptography.exceptions import InvalidTag

from crypto import decrypt_value, encrypt_value, normalize, row_aad

SCHEMA = """
CREATE TABLE records (
    id INTEGER PRIMARY KEY,
    nonce BLOB NOT NULL,
    data BLOB NOT NULL,
    idx INTEGER NOT NULL
);
CREATE INDEX records_idx ON records(idx);
CREATE TABLE plain (
    id INTEGER PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE INDEX plain_value ON plain(value);
"""

def make_dataset(n):
    return [f"user{i:06d}@example.com" for i in range(n)]

def make_queries(values, count, seed):
    rng = random.Random(seed + 1)
    count = min(count, len(values))
    return rng.sample(values, count)

def build_plain_db(path, values):
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    start = time.perf_counter_ns()
    conn.executemany(
        "INSERT INTO plain (id, value) VALUES (?, ?)",
        [(row_id, normalize(value)) for row_id, value in enumerate(values, 1)],
    )
    conn.commit()
    total = time.perf_counter_ns() - start
    conn.close()
    return total

def build_encrypted_db(path, values, index_fn, mode, key):
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    store_times = []
    start = time.perf_counter_ns()
    for row_id, value in enumerate(values, 1):
        row_start = time.perf_counter_ns()
        idx = index_fn(value)
        nonce, ciphertext = encrypt_value(
            mode, key, normalize(value).encode(), row_aad(row_id)
        )
        conn.execute(
            "INSERT INTO records (id, nonce, data, idx) VALUES (?, ?, ?, ?)",
            (row_id, nonce, ciphertext, idx),
        )
        store_times.append(time.perf_counter_ns() - row_start)
    conn.commit()
    total = time.perf_counter_ns() - start
    conn.close()
    return {"total_ns": total, "row_times_ns": store_times}

# Search by blind index, or scan every row when index_fn is None.
def search_encrypted(conn, query, index_fn, mode, key):
    query_norm = normalize(query)
    start = time.perf_counter_ns()
    crypto = 0
    if index_fn is None:
        rows = conn.execute("SELECT id, nonce, data FROM records").fetchall()
    else:
        t0 = time.perf_counter_ns()
        idx = index_fn(query)
        crypto += time.perf_counter_ns() - t0
        rows = conn.execute(
            "SELECT id, nonce, data FROM records WHERE idx = ?", (idx,)
        ).fetchall()
    matches = 0
    false_positives = 0
    for row_id, nonce, ciphertext in rows:
        t0 = time.perf_counter_ns()
        try:
            plain = decrypt_value(mode, key, nonce, ciphertext, row_aad(row_id))
            ok = normalize(plain.decode()) == query_norm
        except InvalidTag:
            ok = False
        crypto += time.perf_counter_ns() - t0
        if ok:
            matches += 1
        else:
            false_positives += 1
    return {
        "total_ns": time.perf_counter_ns() - start,
        "crypto_ns": crypto,
        "candidates": len(rows),
        "false_positives": false_positives,
        "matches": matches,
    }

def search_plain(conn, query):
    start = time.perf_counter_ns()
    rows = conn.execute(
        "SELECT id FROM plain WHERE value = ?", (normalize(query),)
    ).fetchall()
    return {"total_ns": time.perf_counter_ns() - start, "matches": len(rows)}

def run_query_set(conn, queries, index_fn=None, mode=None, key=None, kind="indexed"):
    if kind == "plain":
        return [search_plain(conn, query) for query in queries]
    if kind == "full":
        index_fn = None
    return [
        search_encrypted(conn, query, index_fn, mode, key) for query in queries
    ]
