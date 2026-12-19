from pathlib import Path
import pandas as pd

def file_mb(path):
    return Path(path).stat().st_size / (1024 * 1024)

def time_summary(times_ns):
    ms = pd.Series(times_ns) / 1e6
    return {
        "mean_ms": float(ms.mean()),
        "median_ms": float(ms.median()),
        "p95_ms": float(ms.quantile(0.95)),
    }

def avg(results, key):
    return float(pd.Series([r[key] for r in results]).mean())

def emit(cfg, name, title, rows):
    frame = pd.DataFrame(rows)
    directory = Path(cfg["out_dir"])
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    frame.to_csv(path, index=False)
    print(f"\n{title}")
    print(frame.to_string(index=False, float_format=lambda value: f"{value:.3f}"))
    print(f"CSV: {path}")