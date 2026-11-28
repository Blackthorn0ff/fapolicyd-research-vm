#!/usr/bin/env python3
"""
Расчёт проектного взвешенного покрытия 12 требований ФСТЭК России (Таблица 1, формулы (1)–(2))
и точная дискретная оптимизация порядка правил фильтрации на графе предшествования DAG (формула (3), Рисунок 1).
"""
import argparse
import csv
from collections import defaultdict
from pathlib import Path
import numpy as np

ROOT = Path(__file__).resolve().parent.parent


def read_csv(p: Path):
    with open(p, encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def compute_weights(reqs, alpha):
    aK, aI, aA = alpha
    return {r["req_id"]: aK * int(r["k"]) + aI * int(r["i"]) + aA * int(r["a"]) for r in reqs}


def cov(covered_set, w):
    tot = sum(w.values())
    return sum(w[r] for r in covered_set) / tot if tot else 0.0


def solve_precedence_dp(p, c, pred_masks):
    n = len(p)
    full = (1 << n) - 1
    sum_c = [0.0] * (1 << n)
    for mask in range(1, 1 << n):
        lsb = mask & -mask
        i = lsb.bit_length() - 1
        sum_c[mask] = sum_c[mask ^ lsb] + c[i]

    INF = float("inf")
    dp = [INF] * (1 << n)
    parent = [-1] * (1 << n)
    dp[0] = 0.0

    for mask in range(full):
        cur = dp[mask]
        if cur == INF:
            continue
        c_prefix = sum_c[mask]
        for i in range(n):
            bit = 1 << i
            if (mask & bit) == 0 and (mask & pred_masks[i]) == pred_masks[i]:
                nmask = mask | bit
                cand = cur + p[i] * (c_prefix + c[i])
                if cand < dp[nmask]:
                    dp[nmask] = cand
                    parent[nmask] = i

    order = []
    cur_mask = full
    while cur_mask:
        i = parent[cur_mask]
        order.append(i)
        cur_mask ^= (1 << i)
    order.reverse()
    return dp[full], order


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reqs", default=str(ROOT / "data" / "requirements.csv"))
    ap.add_argument("--matrix", default=str(ROOT / "data" / "coverage_matrix.csv"))
    ap.add_argument("--profile", default=str(ROOT / "data" / "rule_profiles.csv"))
    a = ap.parse_args()

    reqs = read_csv(Path(a.reqs))
    mat = read_csv(Path(a.matrix))
    R_all = [r["req_id"] for r in reqs]

    by_cfg = defaultdict(set)
    for row in mat:
        by_cfg[row["config"].strip()].add(row["req_id"].strip())

    print("=== Таблица 1. Взвешенное проектное покрытие требований ФСТЭК Cov(L) ===")
    summary_rows = []
    for label_a, alpha in (("Равные веса (1/3, 1/3, 1/3)", (1/3, 1/3, 1/3)),
                           ("Альтернативные веса (0.5, 0.3, 0.2)", (0.5, 0.3, 0.2))):
        w = compute_weights(reqs, alpha)
        alt_ootb = by_cfg["std_rules"]
        std_all = by_cfg["std_rules"] | by_cfg["std_integrity_size"] | by_cfg["std_integrity_sha256"] | by_cfg["std_rpmdb"]
        hardened = std_all | by_cfg["custom"]
        actual_alt = set(R_all) - {"T02"}
        print(f"  [{label_a}] sum(w) = {sum(w.values()):.3f}:")
        print(f"    Прав. (ALT из коробки, {len(alt_ootb)}/12): Cov = {cov(alt_ootb, w):.3f}")
        print(f"    Все штатные механизмы ({len(std_all)}/12): Cov = {cov(std_all, w):.3f}")
        print(f"    Усиленный комплекс    ({len(hardened)}/12): Cov = {cov(hardened, w):.3f}")
        print(f"    Факт. стенд ALT MIME ({len(actual_alt)}/12): Cov = {cov(actual_alt, w):.3f}")
        print(f"    Факт. стенд EXT_STRICT ({len(hardened)}/12): Cov = {cov(hardened, w):.3f}")
        for cname, cset in (("std_rules", alt_ootb),
                            ("std_integrity_size", by_cfg["std_integrity_size"]),
                            ("std_integrity_sha256", by_cfg["std_integrity_sha256"]),
                            ("std_rpmdb", by_cfg["std_rpmdb"]),
                            ("custom", by_cfg["custom"]),
                            ("all_standard", std_all),
                            ("hardened_project", hardened),
                            ("hardened_actual_alt11", actual_alt),
                            ("strict_actual_both_os", hardened)):
            summary_rows.append({
                "alpha": f"{alpha[0]:.2f};{alpha[1]:.2f};{alpha[2]:.2f}",
                "config": cname,
                "covered_count": f"{len(cset)}/{len(R_all)}",
                "cov_weighted": round(cov(cset, w), 4),
            })

    with open(ROOT / "results" / "coverage_summary.csv", "w", newline="", encoding="utf-8") as fh:
        wr = csv.DictWriter(fh, fieldnames=list(summary_rows[0].keys()))
        wr.writeheader()
        wr.writerows(summary_rows)

    # DAG rule ordering optimization (Equation 3, Figure 1)
    rows = read_csv(Path(a.profile))
    n = len(rows)
    id_to_idx = {r["rule_id"].strip(): i for i, r in enumerate(rows)}
    p_raw = np.array([float(r["prob_p"]) for r in rows])
    p = p_raw / p_raw.sum()
    c = np.array([float(r["cost_us"]) for r in rows])
    smith = p / c

    pred_masks = [0] * n
    edge_count = 0
    for i, r in enumerate(rows):
        for d in [x.strip() for x in r.get("depends_on", "").split(";") if x.strip()]:
            if d in id_to_idx:
                pred_masks[i] |= (1 << id_to_idx[d])
                edge_count += 1

    t_std = float(np.sum(p * np.cumsum(c)))
    t_opt, opt_indices = solve_precedence_dp(p, c, pred_masks)
    gain_pct = (t_std - t_opt) / t_std * 100.0

    pos_in_opt = {idx: pos for pos, idx in enumerate(opt_indices)}
    violations = sum(
        1 for i in range(n) for j in range(n)
        if ((pred_masks[i] >> j) & 1) and pos_in_opt[j] >= pos_in_opt[i]
    )

    print(f"\n=== Оптимизация порядка правил на графе предшествования DAG (N = {n}, |E| = {edge_count}) ===")
    print(f"  Верхняя аддитивная оценка до перестановки  T(pi_0) = {t_std:.2f} мкс")
    print(f"  Глобальный оптимум ДП на DAG               T(pi*)  = {t_opt:.2f} мкс ({-gain_pct:+.1f} %, нарушений = {violations})")

    out_opt = []
    cum_c_opt = 0.0
    cum_exp_opt = 0.0
    cum_exp_std_arr = np.cumsum(p * np.cumsum(c))
    for new_pos, idx in enumerate(opt_indices, 1):
        r = rows[idx]
        cum_c_opt += c[idx]
        cum_exp_opt += p[idx] * cum_c_opt
        out_opt.append({
            "new_pos": new_pos,
            "orig_pos": idx + 1,
            "rule_id": r["rule_id"],
            "depends_on": r.get("depends_on", ""),
            "rule_text": r["rule_text"],
            "prob_p": round(float(p[idx]), 4),
            "cost_us": round(float(c[idx]), 2),
            "smith_index": round(float(smith[idx]), 6),
            "cum_exp_opt_us": round(float(cum_exp_opt), 2),
            "cum_exp_std_at_k_us": round(float(cum_exp_std_arr[new_pos - 1]), 2),
        })

    with open(ROOT / "results" / "rule_order_opt.csv", "w", newline="", encoding="utf-8") as fh:
        wr = csv.DictWriter(fh, fieldnames=list(out_opt[0].keys()))
        wr.writeheader()
        wr.writerows(out_opt)


if __name__ == "__main__":
    main()
