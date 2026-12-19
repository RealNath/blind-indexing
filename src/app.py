#!/usr/bin/env python3
import argparse
import hashlib

from crypto import derive_keys
from db import make_dataset, make_queries
from experiments import (
    experiment_aead,
    experiment_baseline,
    experiment_hash,
    experiment_truncation,
)
from security import experiment_nonce, experiment_swap

BITS_VARIANTS = [8, 12, 16, 24]

EXPERIMENTS = {
    "baseline": experiment_baseline,
    "truncation": experiment_truncation,
    "hash": experiment_hash,
    "aead": experiment_aead,
    "nonce": experiment_nonce,
    "swap": experiment_swap,
}

def main():
    parser = argparse.ArgumentParser(
        description="Blind indexing evaluation with SQLite and AES AEAD"
    )
    parser.add_argument(
        "command", choices=["all"] + list(EXPERIMENTS.keys()),
        help="experiment to run",
    )
    parser.add_argument(
        "--rows", type=int, default=50000,
        help="dataset rows"
    )
    parser.add_argument(
        "--queries", type=int, default=100,
        help="queries per experiment"
    )
    parser.add_argument(
        "--bits", default=None,
        help="comma separated truncation sizes, e.g. 8,12,16,24",
    )
    parser.add_argument(
        "--hash-rows", type=int, default=200,
        help="rows used for the hash function comparison",
    )
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--time-cost", type=int, default=2,
        help="Argon2id iterations"
    )
    parser.add_argument(
        "--memory-cost", type=int, default=19456,
        help="Argon2id memory in KiB",
    )
    parser.add_argument(
        "--lanes", type=int, default=1,
        help="Argon2id parallelism"
    )
    parser.add_argument(
        "--out-dir", default="results",
        help="directory for CSV results"
    )
    args = parser.parse_args()

    bits = (
        [int(part) for part in args.bits.split(",")]
        if args.bits
        else BITS_VARIANTS
    )
    master = hashlib.sha256(
        f"blind-index-master-{args.seed}".encode()
    ).digest()
    enc_key, idx_key, salt = derive_keys(master)
    values = make_dataset(args.rows)
    cfg = {
        "rows": args.rows,
        "queries": make_queries(values, args.queries, args.seed),
        "values": values,
        "bits": bits,
        "hash_rows": args.hash_rows,
        "seed": args.seed,
        "argon": {
            "time_cost": args.time_cost,
            "memory_cost": args.memory_cost,
            "lanes": args.lanes,
        },
        "out_dir": args.out_dir,
        "enc_key": enc_key,
        "idx_key": idx_key,
        "salt": salt,
    }

    names = list(EXPERIMENTS.keys()) if args.command == "all" else [args.command]
    for name in names:
        EXPERIMENTS[name](cfg)

if __name__ == "__main__":
    main()
