#!/usr/bin/env python3
import argparse
from pathlib import Path
import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns

def save(fig, out_dir, name):
    path = out_dir / name
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)
    print(f"Plot: {path}")

def plot_baseline(results, out_dir):
    df = pd.read_csv(results / "baseline.csv")
    fig, axes = plt.subplots(2, 2, figsize=(12, 8))
    for ax, column, title in [
        (axes[0, 0], "store_total_ms", "Total store time (ms)"),
        (axes[0, 1], "db_mb", "Database size (MB)"),
        (axes[1, 1], "bytes_per_row", "Storage per row (bytes)"),
    ]:
        sns.barplot(data=df, x="method", y=column, ax=ax)
        ax.set_title(title)
    melted = df.melt(
        id_vars="method",
        value_vars=[
            "search_total_mean_ms",
            "search_total_median_ms",
            "search_total_p95_ms",
            "search_crypto_mean_ms",
        ],
        var_name="metric",
        value_name="ms",
    )
    sns.barplot(data=melted, x="method", y="ms", hue="metric", ax=axes[1, 0])
    axes[1, 0].set_yscale("log")
    axes[1, 0].set_title("Search latency (ms, log scale)")
    axes[1, 0].legend(fontsize="small", loc="upper left")
    save(fig, out_dir, "baseline_latency.png")

def plot_truncation(results, out_dir):
    df = pd.read_csv(results / "truncation.csv")
    fig, axes = plt.subplots(2, 2, figsize=(10, 8))

    candidates = df.melt(
        id_vars="bits",
        value_vars=["avg_candidates", "expected_candidates", "avg_false_positives"],
        var_name="metric",
        value_name="value",
    )
    sns.barplot(data=candidates, x="bits", y="value", hue="metric", ax=axes[0, 0])
    axes[0, 0].set_yscale("log")
    axes[0, 0].set_title("Candidates per query")
    axes[0, 0].legend(loc="upper right")

    latency = df.melt(
        id_vars="bits",
        value_vars=["search_total_mean_ms", "search_crypto_mean_ms"],
        var_name="metric",
        value_name="ms",
    )
    sns.barplot(data=latency, x="bits", y="ms", hue="metric", ax=axes[0, 1])
    axes[0, 1].set_title("Search latency (ms)")
    axes[0, 1].legend(loc="upper right")

    sns.barplot(data=df, x="bits", y="db_mb", ax=axes[1, 0])
    axes[1, 0].set_title("Database size (MB)")

    sns.barplot(data=df, x="bits", y="false_positive_ratio", ax=axes[1, 1])
    axes[1, 1].set_title("False positive ratio")

    save(fig, out_dir, "truncation.png")

def plot_hash(results, out_dir):
    df = pd.read_csv(results / "hash.csv")
    fig, axes = plt.subplots(2, 2, figsize=(10, 8))
    sns.barplot(data=df, x="index_function", y="hashes_per_sec", ax=axes[0, 0])
    axes[0, 0].set_yscale("log")
    axes[0, 0].set_title("Index hashing rate")
    melted = df.melt(
        id_vars="index_function",
        value_vars=[
            "store_mean_ms",
            "search_total_mean_ms",
            "search_crypto_mean_ms",
        ],
        var_name="metric",
        value_name="ms",
    )
    sns.barplot(data=melted, x="index_function", y="ms", hue="metric", ax=axes[0, 1])
    axes[0, 1].set_yscale("log")
    axes[0, 1].legend(loc="upper left")
    axes[0, 1].set_title("Store and search latency (ms)")
    sns.barplot(data=df, x="index_function", y="db_mb", ax=axes[1, 0])
    axes[1, 0].set_title("Database size (MB)")
    axes[1, 1].set_visible(False)
    save(fig, out_dir, "hash.png")

def plot_aead(results, out_dir):
    df = pd.read_csv(results / "aead.csv")
    fig, axes = plt.subplots(1, 2, figsize=(8, 4))
    melted = df.melt(
        id_vars="cipher",
        value_vars=[
            "store_mean_ms",
            "search_total_mean_ms",
            "search_crypto_mean_ms",
        ],
        var_name="metric",
        value_name="ms",
    )
    sns.barplot(data=melted, x="cipher", y="ms", hue="metric", ax=axes[0])
    axes[0].set_ylim(0, melted["ms"].max() * 1.25)
    axes[0].legend(fontsize="small")
    axes[0].set_title("AEAD store and search latency (ms)")
    sns.barplot(data=df, x="cipher", y="db_mb", ax=axes[1])
    axes[1].set_title("Database size (MB)")
    save(fig, out_dir, "aead.png")

def plot_checks(results, filename, title, output_name, out_dir):
    df = pd.read_csv(results / filename).set_index("cipher")
    ax = sns.heatmap(df.astype(int), annot=df, fmt="", cbar=False)
    ax.set_title(title)
    save(ax.figure, out_dir, output_name)

def plot_nonce(results, out_dir):
    plot_checks(
        results, "nonce_reuse.csv",
        "Nonce reuse checks",
        "nonce_reuse.png", out_dir,
    )

def plot_swap(results, out_dir):
    plot_checks(
        results, "row_swap.csv",
        "Row swap checks",
        "row_swap.png", out_dir,
    )

def main():
    parser = argparse.ArgumentParser(
        description="Plot blind indexing experiment results"
    )
    parser.add_argument("--results-dir", default="results")
    parser.add_argument(
        "--out-dir", default=None,
        help="directory for PNG plots (default: <results-dir>/plots)",
    )
    args = parser.parse_args()

    results = Path(args.results_dir)
    out_dir = Path(args.out_dir) if args.out_dir else results / "plots"
    out_dir.mkdir(parents=True, exist_ok=True)

    plotters = [
        ("baseline.csv", plot_baseline),
        ("truncation.csv", plot_truncation),
        ("hash.csv", plot_hash),
        ("aead.csv", plot_aead),
        ("nonce_reuse.csv", plot_nonce),
        ("row_swap.csv", plot_swap),
    ]
    for filename, plot in plotters:
        if (results / filename).exists():
            plot(results, out_dir)

if __name__ == "__main__":
    main()
