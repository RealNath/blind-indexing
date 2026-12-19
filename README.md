# Blind Indexing Evaluation
This is a Python + SQLite program for evaluating blind indexing (AES-256-GCM vs AES-256-GCM-SIV, HMAC-SHA256 vs Argon2id, truncation sizes, nonce reuse, row swap). AEAD-encrypted values and a truncated keyed hash column for indexed `WHERE` search.

## Requirements
- Python 3.10+
- `cryptography`
- `pandas`
- `matplotlib`
- `seaborn`

```bash
pip install -r requirements.txt
```

## How to Execute
Run from the project root:
```bash
python src/app.py all
python src/app.py baseline --rows 5000 --queries 100
python src/app.py truncation --bits 8,12,16,24
python src/app.py hash --rows 5000 --hash-rows 200
python src/app.py aead --rows 5000
python src/app.py nonce
python src/app.py swap
```
Results are printed as tables and written as CSV files to `--out-dir` (default is `results/`).

Generate plots from the CSV results:
```bash
python src/plot.py
python src/plot.py --results-dir results --out-dir results/plots
```
Plots are saved to `--out-dir` (default is `results/plots/`).

## Options
| Option | Default | Description |
| --- | --- | --- |
| `--rows` | `50000` | Number of synthetic dataset rows |
| `--queries` | `100` | Queries per experiment |
| `--bits` | - | Comma-separated truncation sizes for the truncation experiment<br>Example: `8,12,16,24` |
| `--hash-rows` | `200` | Rows used to compare HMAC-SHA256 and Argon2id |
| `--seed` | `42` | Random seed |
| `--time-cost` | `2` | Argon2id iterations |
| `--memory-cost` | `19456` | Argon2id memory in KiB |
| `--lanes` | `1` | Argon2id parallelism |
| `--out-dir` | `results` | Output directory for CSV files |

Argon2id is much slower than HMAC, so `hash` builds its database with only
`--hash-rows` rows. Raise the Argon2 parameters for stronger settings.

## Experiments
- `baseline`: plaintext search vs full-table decryption vs blind-indexed search
- `truncation`: candidates, false positives, latency, and storage per index size
- `hash`: HMAC-SHA256 vs Argon2id hashing rate, store/search latency
- `aead`: AES-256-GCM vs AES-256-GCM-SIV latency and storage
- `nonce`: nonce reuse: GCM leaks XOR of plaintexts, GCM-SIV does not
- `swap`: moving ciphertext/nonce between row ids fails AAD authentication

## Files
- `src/app.py`: CLI and configuration
- `src/crypto.py`: key derivation, blind index, AEAD wrappers
- `src/db.py`: SQLite operations, dataset and query generation
- `src/report.py`: timing statistics, CSV and table output
- `src/experiments.py`: performance experiments
- `src/security.py`: nonce reuse and row swap checks
- `src/plot.py`: CSV-to-PNG plots with pandas, seaborn, and matplotlib
