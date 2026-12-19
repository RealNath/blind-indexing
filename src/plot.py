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
    fig, ax = plt.subplots(figsize=(6, 5))
    sns.barplot(data=df, x="method", y="search_total_mean_ms", ax=ax)
    ax.set_yscale("log")
    ax.set_title("Search latency by method")
    save(fig, out_dir, "baseline_latency.png")

def plot_truncation(results, out_dir):
    df = pd.read_csv(results / "truncation.csv")
    fig, axes = plt.subplots(1, 2)
    sns.barplot(data=df, x="bits", y="avg_candidates", ax=axes[0])
    axes[0].set_yscale("log")
    axes[0].set_title("Candidates per query")
    sns.barplot(data=df, x="bits", y="search_total_mean_ms", ax=axes[1])
    axes[1].set_title("Search latency (ms)")
    save(fig, out_dir, "truncation.png")

def plot_hash(results, out_dir):
    df = pd.read_csv(results / "hash.csv")
    fig, axes = plt.subplots(
        1, 2, figsize=(9, 5)
    )
    sns.barplot(data=df, x="index_function", y="hashes_per_sec", ax=axes[0])
    axes[0].set_yscale("log")
    axes[0].set_title("Index hashing rate")
    melted = df.melt(
        id_vars="index_function",
        value_vars=["store_mean_ms", "search_total_mean_ms"],
        var_name="metric",
        value_name="ms",
    )
    sns.barplot(data=melted, x="index_function", y="ms", hue="metric", ax=axes[1])
    axes[1].set_yscale("log")
    axes[1].legend(fontsize="small", loc="upper left")
    axes[1].set_title("Store and search latency (ms)")
    save(fig, out_dir, "hash.png")

def plot_aead(results, out_dir):
    df = pd.read_csv(results / "aead.csv")
    melted = df.melt(
        id_vars="cipher",
        value_vars=["store_mean_ms", "search_total_mean_ms"],
        var_name="metric",
        value_name="ms",
    )
    ax = sns.barplot(data=melted, x="cipher", y="ms", hue="metric")
    ax.set_ylim(0, melted["ms"].max() * 1.25)
    ax.set_title("AEAD store and search latency (ms)")
    save(ax.figure, out_dir, "aead.png")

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
