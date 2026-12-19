import sqlite3
import statistics
import tempfile
import time
from pathlib import Path

from crypto import blind_index
from db import build_encrypted_db, build_plain_db, make_queries, run_query_set
from report import avg, emit, file_mb, time_summary

def store_mean_ms(store):
    return statistics.mean(store["row_times_ns"]) / 1e6

def experiment_baseline(cfg):
    values, queries = cfg["values"], cfg["queries"]
    index_fn = lambda value: blind_index("hmac", value, cfg, 16)
    rows = []
    with tempfile.TemporaryDirectory(prefix="blindindex_") as tmp:
        tmp_path = Path(tmp)
        plain_path = tmp_path / "plain.sqlite"
        plain_store_ns = build_plain_db(plain_path, values)
        conn = sqlite3.connect(plain_path)
        plain_results = run_query_set(conn, queries, kind="plain")
        conn.close()
        plain_summary = time_summary([r["total_ns"] for r in plain_results])
        plain_bytes = plain_path.stat().st_size
        rows.append(
            {
                "method": "plaintext",
                "rows": len(values),
                "store_total_ms": plain_store_ns / 1e6,
                "store_mean_ms": plain_store_ns / 1e6 / len(values),
                "db_mb": file_mb(plain_path),
                "bytes_per_row": plain_bytes / len(values),
                "search_total_mean_ms": plain_summary["mean_ms"],
                "search_total_median_ms": plain_summary["median_ms"],
                "search_total_p95_ms": plain_summary["p95_ms"],
                "search_crypto_mean_ms": 0.0,
                "avg_candidates": 1.0,
            }
        )

        enc_path = tmp_path / "encrypted.sqlite"
        store = build_encrypted_db(enc_path, values, index_fn, "gcm", cfg["enc_key"])
        conn = sqlite3.connect(enc_path)
        indexed = run_query_set(
            conn, queries, index_fn, "gcm", cfg["enc_key"], "indexed"
        )
        full = run_query_set(conn, queries, kind="full", mode="gcm", key=cfg["enc_key"])
        conn.close()
        enc_bytes = enc_path.stat().st_size
        for method, results in [
            ("encrypted_full_decrypt", full),
            ("encrypted_blind_index", indexed),
        ]:
            summary = time_summary([r["total_ns"] for r in results])
            rows.append(
                {
                    "method": method,
                    "rows": len(values),
                    "store_total_ms": store["total_ns"] / 1e6,
                    "store_mean_ms": store_mean_ms(store),
                    "db_mb": enc_bytes / (1024 * 1024),
                    "bytes_per_row": enc_bytes / len(values),
                    "search_total_mean_ms": summary["mean_ms"],
                    "search_total_median_ms": summary["median_ms"],
                    "search_total_p95_ms": summary["p95_ms"],
                    "search_crypto_mean_ms": avg(results, "crypto_ns") / 1e6,
                    "avg_candidates": avg(results, "candidates"),
                }
            )
    emit(
        cfg,
        "baseline.csv",
        f"Baseline latency (rows={len(values)}, queries={len(queries)})",
        rows,
    )

def experiment_truncation(cfg):
    values, queries = cfg["values"], cfg["queries"]
    rows = []
    with tempfile.TemporaryDirectory(prefix="blindindex_") as tmp:
        for bits in cfg["bits"]:
            index_fn = lambda value: blind_index("hmac", value, cfg, bits)
            path = Path(tmp) / f"trunc_{bits}.sqlite"
            build_encrypted_db(path, values, index_fn, "gcm", cfg["enc_key"])
            size = path.stat().st_size
            conn = sqlite3.connect(path)
            results = run_query_set(
                conn, queries, index_fn, "gcm", cfg["enc_key"], "indexed"
            )
            conn.close()
            summary = time_summary([r["total_ns"] for r in results])
            total_candidates = sum(r["candidates"] for r in results)
            total_fp = sum(r["false_positives"] for r in results)
            rows.append(
                {
                    "bits": bits,
                    "rows": len(values),
                    "expected_candidates": len(values) / (2**bits),
                    "avg_candidates": avg(results, "candidates"),
                    "avg_false_positives": avg(results, "false_positives"),
                    "false_positive_ratio": (
                        total_fp / total_candidates if total_candidates else 0.0
                    ),
                    "search_total_mean_ms": summary["mean_ms"],
                    "search_crypto_mean_ms": avg(results, "crypto_ns") / 1e6,
                    "db_mb": size / (1024 * 1024),
                    "bytes_per_row": size / len(values),
                }
            )
    emit(
        cfg,
        "truncation.csv",
        f"Index truncation (rows={len(values)}, queries={len(queries)})",
        rows,
    )

# Measure raw index hashing speed in hashes per second.
def benchmark_hash(index_fn, sample):
    start = time.perf_counter_ns()
    for value in sample:
        index_fn(value)
    elapsed = (time.perf_counter_ns() - start) / 1e9
    return len(sample) / elapsed

def experiment_hash(cfg):
    n = min(cfg["rows"], cfg["hash_rows"])
    values = cfg["values"][:n]
    queries = make_queries(values, len(cfg["queries"]), cfg["seed"] + 2)
    probe = cfg["values"][: min(50, len(cfg["values"]))]
    rows = []
    with tempfile.TemporaryDirectory(prefix="blindindex_") as tmp:
        for kind in ["hmac", "argon2id"]:
            index_fn = lambda value: blind_index(kind, value, cfg, 16)
            rate = benchmark_hash(index_fn, probe)
            path = Path(tmp) / f"hash_{kind}.sqlite"
            store = build_encrypted_db(path, values, index_fn, "gcm", cfg["enc_key"])
            size = path.stat().st_size
            conn = sqlite3.connect(path)
            results = run_query_set(
                conn, queries, index_fn, "gcm", cfg["enc_key"], "indexed"
            )
            conn.close()
            summary = time_summary([r["total_ns"] for r in results])
            argon = cfg["argon"]
            params = (
                "SHA-256"
                if kind == "hmac"
                else f"t={argon['time_cost']},m={argon['memory_cost']}KiB,p={argon['lanes']}"
            )
            rows.append(
                {
                    "index_function": kind,
                    "params": params,
                    "hashes_per_sec": rate,
                    "rows": n,
                    "store_mean_ms": store_mean_ms(store),
                    "search_total_mean_ms": summary["mean_ms"],
                    "search_crypto_mean_ms": avg(results, "crypto_ns") / 1e6,
                    "db_mb": size / (1024 * 1024),
                    "bytes_per_row": size / n,
                }
            )
    emit(
        cfg,
        "hash.csv",
        f"Index function speed (rows={n}, queries={len(queries)}, bits=16)",
        rows,
    )

def experiment_aead(cfg):
    values, queries = cfg["values"], cfg["queries"]
    index_fn = lambda value: blind_index("hmac", value, cfg, 16)
    rows = []
    with tempfile.TemporaryDirectory(prefix="blindindex_") as tmp:
        for mode, label in [("gcm", "AES-256-GCM"), ("siv", "AES-256-GCM-SIV")]:
            path = Path(tmp) / f"aead_{mode}.sqlite"
            store = build_encrypted_db(path, values, index_fn, mode, cfg["enc_key"])
            size = path.stat().st_size
            conn = sqlite3.connect(path)
            results = run_query_set(
                conn, queries, index_fn, mode, cfg["enc_key"], "indexed"
            )
            conn.close()
            summary = time_summary([r["total_ns"] for r in results])
            rows.append(
                {
                    "cipher": label,
                    "rows": len(values),
                    "store_mean_ms": store_mean_ms(store),
                    "search_total_mean_ms": summary["mean_ms"],
                    "search_crypto_mean_ms": avg(results, "crypto_ns") / 1e6,
                    "db_mb": size / (1024 * 1024),
                    "bytes_per_row": size / len(values),
                }
            )
    emit(
        cfg,
        "aead.csv",
        f"AEAD comparison (rows={len(values)}, queries={len(queries)}, bits=16)",
        rows,
    )
