#!/usr/bin/env python3
"""
Генерация всех трёх иллюстраций статьи (300 DPI) напрямую из верифицированных CSV в results/:
  - figures/fig1_dag_rules.png   (Рисунок 1: верхняя аддитивная оценка на DAG до и после перестановки)
  - figures/fig2_ofat_latency.png (Рисунок 2: однофакторный бенчмарк К1–К7, ± 95 % ДИ)
  - figures/fig3_cache_curve.png  (Рисунок 3: кривая кэша obj_cache_size и точка простого C = 257)
"""
import csv
import math
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
import numpy as np
from scipy import stats

ROOT = Path(__file__).resolve().parent.parent
RES = ROOT / "results"
FIG = ROOT / "figures"
FIG.mkdir(exist_ok=True)

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 9.5,
})

BLUE = "#1b6ca8"
GREEN = "#189e68"
ORANGE = "#e05a26"
PURPLE = "#7a49b7"
RED = "#d62728"


def read_csv(name: str):
    with open(RES / name, encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def make_fig1_dag():
    rows = sorted(read_csv("rule_order_opt.csv"), key=lambda r: int(r["new_pos"]))
    x = np.arange(1, len(rows) + 1)
    y_std = [float(r["cum_exp_std_at_k_us"]) for r in rows]
    y_opt = [float(r["cum_exp_opt_us"]) for r in rows]

    fig, ax = plt.subplots(figsize=(7.6, 2.95), dpi=300, facecolor="white")
    ax.grid(True, linestyle="--", color="#d5d5d5", linewidth=0.7, zorder=0)
    ax.set_axisbelow(True)
    ax.plot(x, y_std, color=ORANGE, marker="o", markersize=6, linewidth=2.1,
            label=f"Исходный порядок π₀ (верхняя оценка {y_std[-1]:.1f} мкс)".replace(".", ","))
    ax.plot(x, y_opt, color=BLUE, marker="s", markersize=6, linewidth=2.1,
            label=f"Оптимальный порядок на DAG π* ({y_opt[-1]:.1f} мкс)".replace(".", ","))
    ax.set_xticks(x)
    ax.set_xlabel("Позиция k в списке правил фильтрации")
    ax.set_ylabel("Накопленное E[T] (мкс)")
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.legend(loc="upper left", frameon=True, facecolor="white", edgecolor="#cccccc")
    fig.tight_layout()
    out = FIG / "fig1_dag_rules.png"
    fig.savefig(out, dpi=300)
    plt.close(fig)
    print("Saved:", out)


def make_fig2_ofat():
    rows = read_csv("perf_ofat_raw.csv")
    cfgs = [
        ("K1_NONE_8191",   "К1\\nnone\\nC=8191",        BLUE),
        ("K2_SIZE_8191",   "К2\\nsize\\nC=8191",        BLUE),
        ("K3_SHA_8191",    "К3\\nsha256\\nC=8191",      GREEN),
        ("K4_SHA_1024",    "К4\\nsha256\\nC=1024",      GREEN),
        ("K5_SHA_128",     "К5\\nsha256\\nC=128",       ORANGE),
        ("K6_SHA_128_OPT", "К6\\nsha256\\nπ*, C=128",   PURPLE),
        ("K7_SHA_128_Q64", "К7\\nsha256\\nQ=64, C=128", ORANGE),
    ]

    fig, axes = plt.subplots(1, 2, figsize=(11.4, 3.5), dpi=300, facecolor="white")
    titles = [
        ("alt11", "ALT Server 11.1 (fapolicyd 1.3.3) (n = 30 серий)", 390),
        ("redos8", "РЕД ОС 8 (fapolicyd 1.6) (n = 30 серий)", 690),
    ]

    for idx, (os_key, title, ymax) in enumerate(titles):
        ax = axes[idx]
        ax.grid(True, axis="y", linestyle="--", color="#d5d5d5", linewidth=0.7, zorder=0)
        ax.set_axisbelow(True)
        means, cis, labels, colors = [], [], [], []
        for cid, lbl, col in cfgs:
            vals = np.array([float(r["avg_latency_us"]) for r in rows if r["os_name"] == os_key and r["config_id"] == cid])
            m = float(vals.mean())
            sd = float(vals.std(ddof=1))
            ci = float(stats.t.ppf(0.975, len(vals) - 1) * sd / math.sqrt(len(vals)))
            means.append(m)
            cis.append(ci)
            labels.append(lbl)
            colors.append(col)

        x = np.arange(len(cfgs))
        bars = ax.bar(x, means, yerr=cis, color=colors, width=0.58, capsize=3.5,
                      error_kw=dict(ecolor="#222222", elinewidth=1.0), zorder=3)
        for bx, m, ci in zip(bars, means, cis):
            ax.text(bx.get_x() + bx.get_width() / 2, m + ci + ymax * 0.022,
                    f"{m:.1f}".replace(".", ","), ha="center", va="bottom", fontsize=8.0)

        ax.set_xticks(x)
        ax.set_xticklabels(labels, fontsize=7.8)
        ax.set_ylim(0, ymax)
        ax.set_title(title, fontsize=10.3, pad=7)
        if idx == 0:
            ax.set_ylabel("Средняя задержка ± 95 % ДИ (мкс)")
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)

    fig.tight_layout()
    out = FIG / "fig2_ofat_latency.png"
    fig.savefig(out, dpi=300)
    plt.close(fig)
    print("Saved:", out)


def make_fig3_cache():
    rows = read_csv("cache_curve.csv")
    fig = plt.figure(figsize=(11.2, 3.25), dpi=300, facecolor="white")
    gs = fig.add_gridspec(1, 2, left=0.062, right=0.938, bottom=0.175, top=0.895, wspace=0.19)

    main_c = [16, 32, 64, 128, 256, 512, 1024, 8191]
    x_pos_map = {c: np.log2(c) for c in main_c}
    x_257 = np.log2(256) + 0.22

    for idx, (os_key, title) in enumerate([
        ("alt11", "ALT Server 11.1 (fapolicyd 1.3.3)"),
        ("redos8", "РЕД ОС 8 (fapolicyd 1.6)"),
    ]):
        ax1 = fig.add_subplot(gs[0, idx])
        ax2 = ax1.twinx()

        sub_main = sorted(
            [r for r in rows if r["os_name"] == os_key and int(r["obj_cache_size"]) in main_c],
            key=lambda r: int(r["obj_cache_size"]),
        )
        r_257 = next(r for r in rows if r["os_name"] == os_key and int(r["obj_cache_size"]) == 257)

        xs = [x_pos_map[int(r["obj_cache_size"])] for r in sub_main]
        hs = [float(r["hit_ratio_emp"]) for r in sub_main]
        lats = [float(r["latency_us"]) for r in sub_main]
        h_257 = float(r_257["hit_ratio_emp"])
        lat_257 = float(r_257["latency_us"])

        ax1.grid(True, linestyle="--", color="#d5d5d5", linewidth=0.7, zorder=0)
        ax1.set_axisbelow(True)

        l1, = ax1.plot(xs, hs, color=BLUE, marker="o", markersize=6.2, linewidth=2.0, zorder=3,
                       label="Доля попаданий h (C = 16..8191)")
        l2, = ax2.plot(xs, lats, color=ORANGE, linestyle="--", marker="s", markersize=5.8, linewidth=1.9, zorder=3,
                       label="Средняя задержка (мкс)")

        ax1.axvline(x_257, color="#bbbbbb", linestyle=":", linewidth=0.8, zorder=1)
        ax1.scatter([x_257], [h_257], color=RED, marker="D", s=52, zorder=5)
        ax2.scatter([x_257], [lat_257], facecolor="white", edgecolor=ORANGE, linewidth=2.0, marker="D", s=50, zorder=5)

        ax1.set_title(title, fontsize=10.5, pad=7)
        ax1.set_xlabel("Размер кэша объектов obj_cache_size (Q = 800, sha256)", fontsize=9.3)
        ax1.set_xticks([x_pos_map[c] for c in main_c])
        ax1.set_xticklabels([str(c) for c in main_c], fontsize=8.6)
        ax1.set_xlim(np.log2(16) - 0.45, np.log2(8191) + 0.45)

        ax1.set_ylim(0.55, 1.035)
        ax1.set_yticks([0.6, 0.7, 0.8, 0.9, 1.0])
        if idx == 0:
            ax1.set_ylabel("Доля попаданий в кэш объектов h", color=BLUE, fontsize=9.5)
        ax1.tick_params(axis="y", colors="#222222", labelsize=9.0)

        ax2.set_ylim(0, 1880)
        ax2.set_yticks([0, 500, 1000, 1500])
        ax2.tick_params(axis="y", colors=ORANGE, labelsize=8.8)
        if idx == 1:
            ax2.set_ylabel("Средняя задержка (мкс)", color=ORANGE, fontsize=9.5)

        ax1.spines["top"].set_visible(False)
        ax2.spines["top"].set_visible(False)

        h_str = f"{h_257:.3f}".replace(".", ",")
        lat_str = f"{lat_257:.1f}".replace(".", ",")
        legend_handles = [
            l1,
            Line2D([0], [0], marker="D", color="none", markerfacecolor=RED, markeredgecolor=RED, markersize=6.5,
                   label=f"Простое C = 257: h = {h_str}"),
            l2,
            Line2D([0], [0], marker="D", color="none", markerfacecolor="white", markeredgecolor=ORANGE,
                   markeredgewidth=1.9, markersize=6.3, label=f"Простое C = 257: {lat_str} мкс"),
        ]
        loc_y = 0.50 if idx == 0 else 0.47
        ax1.legend(handles=legend_handles, loc="center right", bbox_to_anchor=(0.985, loc_y),
                   fontsize=7.9, frameon=True, facecolor="white", edgecolor="#cccccc", framealpha=0.94)

    out = FIG / "fig3_cache_curve.png"
    fig.savefig(out, dpi=300)
    plt.close(fig)
    print("Saved:", out)


def main():
    make_fig1_dag()
    make_fig2_ofat()
    make_fig3_cache()


if __name__ == "__main__":
    main()
