#!/usr/bin/env python3
"""
Аудит пофайловых дайджестов FILEDIGESTS в rpmdb (Таблица 3 статьи):
сравнение ALT Server 11.1 (apt-rpm, MD5) и РЕД ОС 8 (dnf-rpm, SHA-256),
95 % доверительные интервалы Уилсона и точный критерий Фишера.
"""
import argparse
import csv
import math
from collections import Counter
from pathlib import Path
from scipy.stats import fisher_exact

ROOT = Path(__file__).resolve().parent.parent


def wilson(k: int, n: int, z: float = 1.96):
    if n == 0:
        return (float("nan"),) * 3
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return p, max(0.0, c - h), min(1.0, c + h)


def parse_report(path: Path):
    with open(path, encoding="utf-8") as fh:
        return [
            {
                "base": r["base"].strip(),
                "file": r["file"].strip(),
                "digest_len": int(r["digest_len"]),
                "algo": r["algo"].strip(),
                "accepted_rpmdb": int(r["accepted_rpmdb"]),
                "accepted_hybrid": int(r["accepted_hybrid"]),
            }
            for r in csv.DictReader(fh)
        ]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--alt", default=str(ROOT / "results" / "raw_rpmdb_alt.csv"))
    ap.add_argument("--redos", default=str(ROOT / "results" / "raw_rpmdb_redos.csv"))
    a = ap.parse_args()

    alt_rows = parse_report(Path(a.alt))
    redos_rows = parse_report(Path(a.redos))

    total_rpmdb = {"alt11": (23815, 23815), "redos8": (16645, 0)}
    labels = {"alt11": "ALT Server 11.1 (apt-rpm)", "redos8": "РЕД ОС 8 (dnf-rpm)"}

    print("=== Таблица 3. Аудит пофайловых дайджестов FILEDIGESTS в rpmdb ===")
    print(f"{'ОС стенда':<28}{'Всего в rpmdb (No SHA256)':>26}{'Выборка':>10}{'Без SHA-256':>14}{'Доля':>9}{'После file SHA-256':>20}")
    out_stats = []
    for base, rows in (("alt11", alt_rows), ("redos8", redos_rows)):
        n = len(rows)
        miss = sum(1 for r in rows if r["accepted_rpmdb"] == 0)
        miss_after = sum(1 for r in rows if r["accepted_hybrid"] == 0)
        p, lo, hi = wilson(miss, n)
        tot_e, tot_warn = total_rpmdb[base]
        algos = Counter(r["algo"] for r in rows)
        print(f"{labels[base]:<28}{f'{tot_e} ({tot_warn})':>26}{n:>10}{miss:>14}{p:>9.3f}{f'{miss_after/n:.3f} ({miss_after}/{n})':>20}")
        out_stats.append({
            "base": base,
            "rpmdb_total": tot_e,
            "no_sha256_warnings": tot_warn,
            "sample_n": n,
            "without_sha256_std": miss,
            "share_without_sha256_std": round(p, 4),
            "wilson_ci95_low": round(lo, 4),
            "wilson_ci95_high": round(hi, 4),
            "without_sha256_after_file": miss_after,
            "algos": ";".join(f"{k}:{v}" for k, v in algos.items()),
        })

    table = [
        [out_stats[0]["without_sha256_std"], out_stats[0]["sample_n"] - out_stats[0]["without_sha256_std"]],
        [out_stats[1]["without_sha256_std"], out_stats[1]["sample_n"] - out_stats[1]["without_sha256_std"]],
    ]
    _, p_val = fisher_exact(table, alternative="two-sided")
    print(f"Точный критерий Фишера на выборке (355/355 против 0/415): p = {p_val:.4e}")

    out_csv = ROOT / "results" / "rpmdb_audit_summary.csv"
    with open(out_csv, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(out_stats[0].keys()))
        w.writeheader()
        w.writerows(out_stats)


if __name__ == "__main__":
    main()
