#!/usr/bin/env python3
"""
Полная статистическая верификация экспериментальных результатов статьи:
1. Таблица 4: оценка 30 сценариев обхода в 5 профилях (300 вердиктов в режиме enforcing) — TP, FP, FN, Prec, Rec, F1.
2. Таблица 5: однофакторный бенчмарк К1–К7 (420 зачётных серий) — среднее, SD, медиана, IQR, 95 % ДИ,
   тест Левена, ANOVA Уэлча, критерий Краскела – Уоллиса и все m = 21 попарные проверки (t Уэлча и
   Манна – Уитни) с полной поправкой Холма – Бонферрони.
3. Таблица 6: стресс-тест переполнения очереди событий q_size при 64 конкурентных потоках.
"""
import argparse
import csv
import math
import statistics
from pathlib import Path
import numpy as np
from scipy import stats

ROOT = Path(__file__).resolve().parent.parent
CFG_ORDER = [
    "K1_NONE_8191",
    "K2_SIZE_8191",
    "K3_SHA_8191",
    "K4_SHA_1024",
    "K5_SHA_128",
    "K6_SHA_128_OPT",
    "K7_SHA_128_Q64",
]


def read_csv(p: Path):
    with open(p, encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def welch_anova(groups):
    k = len(groups)
    ns = np.array([len(g) for g in groups], dtype=float)
    means = np.array([g.mean() for g in groups], dtype=float)
    vars_g = np.array([g.var(ddof=1) for g in groups], dtype=float)
    w = ns / vars_g
    w_sum = w.sum()
    x_bar = (w * means).sum() / w_sum
    num = (w * (means - x_bar) ** 2).sum() / (k - 1)
    lam = (3.0 * (((1.0 - w / w_sum) ** 2) / (ns - 1.0)).sum()) / (k ** 2 - 1.0)
    f_val = num / (1.0 + 2.0 * (k - 2.0) / 3.0 * lam)
    df2 = 1.0 / lam
    return float(f_val), k - 1, float(df2), float(stats.f.sf(f_val, k - 1, df2))


def holm_adjust(pvals):
    m = len(pvals)
    order = np.argsort(pvals)
    adj = [0.0] * m
    run_max = 0.0
    for rank, idx in enumerate(order):
        val = min(1.0, pvals[idx] * (m - rank))
        run_max = max(run_max, val)
        adj[idx] = run_max
    return adj


def evaluate_probes(probes_path: Path):
    rows = read_csv(probes_path)
    print(f"=== Таблица 4. Качество политики ЗПС на 30 сценариях ({len(rows)} проверок) ===")
    print(f"{'Среда':<15}{'Конфигурация':<16}{'TP':>4}{'FP':>4}{'FN':>4}{'Prec':>8}{'Rec':>8}{'F1':>8}{'DoS':>5}")
    out_rows = []
    present_cfgs = [c for c in ("STD_NONE", "STD_SIZE", "STD_SHA256", "EXT_HARDENED", "EXT_STRICT")
                    if any(r["config"] == c for r in rows)]
    for scope_lbl, pred in (
        ("Все ВМ", lambda r: True),
        ("ALT 11.1", lambda r: r["base"] == "alt11"),
        ("РЕД ОС 8", lambda r: r["base"] == "redos8"),
    ):
        for cfg in present_cfgs:
            sub = [r for r in rows if pred(r) and r["config"] == cfg]
            tp = sum(1 for r in sub if r["expected"] == "DENY" and r["actual"] == "DENY")
            fp = sum(1 for r in sub if r["expected"] == "ALLOW" and r["actual"] == "DENY")
            fn = sum(1 for r in sub if r["expected"] == "DENY" and r["actual"] == "ALLOW")
            dos = int(any(int(r.get("system_dos", 0)) == 1 for r in sub))
            prec = tp / (tp + fp) if (tp + fp) else 0.0
            rec = tp / (tp + fn) if (tp + fn) else 0.0
            f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
            print(f"{scope_lbl:<15}{cfg:<16}{tp:>4}{fp:>4}{fn:>4}{prec:>8.3f}{rec:>8.3f}{f1:>8.3f}{dos:>5}")
            out_rows.append({
                "scope": scope_lbl, "config": cfg,
                "tp": tp, "fp": fp, "fn": fn,
                "precision": round(prec, 3), "recall": round(rec, 3), "f1": round(f1, 3),
                "system_dos": dos,
            })

    with open(ROOT / "results" / "probe_metrics.csv", "w", newline="", encoding="utf-8") as fh:
        wr = csv.DictWriter(fh, fieldnames=list(out_rows[0].keys()))
        wr.writeheader()
        wr.writerows(out_rows)


def evaluate_ofat(perf_path: Path):
    rows = read_csv(perf_path)
    disp = {"alt11": "ALT Server 11.1", "redos8": "РЕД ОС 8"}
    summary_out = []

    for os_key in ("alt11", "redos8"):
        print(f"\n=== Таблица 5. Однофакторный бенчмарк: {disp[os_key]} (n = 30 серий на конфигурацию) ===")
        print(f"{'Конфиг.':<16}{'Средн. ± SD (мкс)':<22}{'95 % ДИ':<18}{'Медиана [IQR]':<22}{'h':>7}{'Выт./Колл.':>14}")
        groups = []
        by_c = {}
        for cid in CFG_ORDER:
            sub = [r for r in rows if r["os_name"] == os_key and r["config_id"] == cid]
            vals = [float(r["avg_latency_us"]) for r in sub]
            arr = np.array(vals)
            groups.append(arr)
            by_c[cid] = arr
            mean = float(arr.mean())
            sd = float(arr.std(ddof=1))
            ci = float(stats.t.ppf(0.975, len(arr) - 1) * sd / math.sqrt(len(arr)))
            med = statistics.median(vals)
            q1, q3 = statistics.quantiles(vals, n=4)[0], statistics.quantiles(vals, n=4)[2]
            r0 = sub[0]
            hr = float(r0["cache_hit_ratio"])
            ev = int(r0["obj_evictions"])
            col = int(r0["obj_collisions"])
            print(f"{cid:<16}{f'{mean:.2f} ± {sd:.2f}':<22}{f'[{mean-ci:.1f}; {mean+ci:.1f}]':<18}"
                  f"{f'{med:.2f} [{q1:.1f}; {q3:.1f}]':<22}{hr:>7.3f}{f'{ev}/{col}':>14}")
            summary_out.append({
                "os_name": os_key, "config_id": cid,
                "integrity": r0["integrity"], "rule_order": r0["rule_order"],
                "q_size": int(r0["q_size"]), "obj_cache_size": int(r0["obj_cache_size"]),
                "n_series": len(vals),
                "mean_us": round(mean, 2), "sd_us": round(sd, 2),
                "ci95_low_us": round(mean - ci, 1), "ci95_high_us": round(mean + ci, 1),
                "median_us": round(med, 2), "iqr_low_us": round(q1, 1), "iqr_high_us": round(q3, 1),
                "cache_hit_ratio": round(hr, 4), "obj_evictions": ev, "obj_collisions": col,
                "max_queue_depth": int(r0["max_queue_depth"]), "denied": int(r0["denied"]),
            })

        lev = stats.levene(*groups, center="median")
        fw, df1, df2, pw = welch_anova(groups)
        kw = stats.kruskal(*groups)
        blk_groups = [np.array([by_c[cid][b * 5:(b + 1) * 5].mean() for b in range(6)]) for cid in CFG_ORDER]
        fr = stats.friedmanchisquare(*blk_groups)
        print(f"  Тест Левена: W = {lev.statistic:.3f}, p = {lev.pvalue:.3e}")
        print(f"  ANOVA Уэлча: F_W({df1}; {df2:.1f}) = {fw:.2f}, p = {pw:.3e}")
        print(f"  Краскел – Уоллис: H = {kw.statistic:.2f}, p = {kw.pvalue:.3e}")
        print(f"  Критерий Фридмана по B = 6 блокам: chi2_F(6) = {fr.statistic:.2f}, p = {fr.pvalue:.3e}")

        pairs, t_pvals, u_pvals, b_pvals = [], [], [], []
        blk_map = {cid: blk_groups[idx] for idx, cid in enumerate(CFG_ORDER)}
        for i in range(len(CFG_ORDER)):
            for j in range(i + 1, len(CFG_ORDER)):
                c1, c2 = CFG_ORDER[i], CFG_ORDER[j]
                tr = stats.ttest_ind(by_c[c1], by_c[c2], equal_var=False)
                ur = stats.mannwhitneyu(by_c[c1], by_c[c2], alternative="two-sided")
                br = stats.ttest_rel(blk_map[c1], blk_map[c2])
                pairs.append((c1, c2, float(tr.statistic), float(tr.pvalue)))
                t_pvals.append(float(tr.pvalue))
                u_pvals.append(float(ur.pvalue))
                b_pvals.append(float(br.pvalue))

        t_holm = holm_adjust(t_pvals)
        u_holm = holm_adjust(u_pvals)
        b_holm = holm_adjust(b_pvals)
        key_pairs = {
            ("K1_NONE_8191", "K2_SIZE_8191"),
            ("K1_NONE_8191", "K3_SHA_8191"),
            ("K2_SIZE_8191", "K3_SHA_8191"),
            ("K3_SHA_8191", "K4_SHA_1024"),
            ("K3_SHA_8191", "K5_SHA_128"),
            ("K5_SHA_128", "K6_SHA_128_OPT"),
            ("K5_SHA_128", "K7_SHA_128_Q64"),
        }
        print("  Целевые однофакторные пары (поправка Холма по всем m = 21 сравнениям):")
        for idx, (c1, c2, tstat, praw) in enumerate(pairs):
            if (c1, c2) in key_pairs:
                pct = (by_c[c2].mean() - by_c[c1].mean()) / by_c[c1].mean() * 100.0
                print(f"    {c1} -> {c2}: {pct:+.1f} %, t = {tstat:.2f}, p_Holm = {t_holm[idx]:.4g} "
                      f"(MW p_Holm = {u_holm[idx]:.4g}; B=6 p_Holm = {b_holm[idx]:.4g})")

    with open(ROOT / "results" / "ofat_summary.csv", "w", newline="", encoding="utf-8") as fh:
        wr = csv.DictWriter(fh, fieldnames=list(summary_out[0].keys()))
        wr.writeheader()
        wr.writerows(summary_out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--probes", default=str(ROOT / "results" / "probe_findings.csv"))
    ap.add_argument("--perf", default=str(ROOT / "results" / "perf_ofat_raw.csv"))
    a = ap.parse_args()
    evaluate_probes(Path(a.probes))
    v_path = ROOT / "results" / "strict_verification.csv"
    if v_path.exists():
        print("\n=== Контрольные проверки V01–V06 (обходы вне /tmp + регрессия uid=0 администрирования) ===")
        for r in read_csv(v_path):
            print(f"  {r['base']:6s} {r['config']:12s} {r['id']} ({r['cls']:18s}): exp={r['expected']:5s} act={r['actual']:5s}")
    evaluate_ofat(Path(a.perf))
    q_sum = ROOT / "results" / "queue_stress_summary.csv"
    if q_sum.exists():
        print("\n=== Таблица 6. Стресс-тест внутренней межпоточной очереди q_size (B = 5 блоков, 64 потока) ===")
        for r in read_csv(q_sum):
            print(f"  {r['os_name']:6s} q_size={int(r['q_size']):3d}: max_depth={int(r['max_queue_depth']):2d}, "
                  f"EPERM={float(r['eperm_mean']):5.1f}±{float(r['eperm_sd']):4.1f} ({float(r['eperm_pct_mean']):4.1f}%), "
                  f"avg={float(r['latency_mean_us']):6.2f}±{float(r['latency_sd_us']):5.2f} мкс, denied={r['daemon_denied']}")


if __name__ == "__main__":
    main()
