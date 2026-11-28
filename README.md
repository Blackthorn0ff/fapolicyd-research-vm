# fapolicyd-research-vm

**Материалы, наборы правил, сырые стендовые данные и скрипты воспроизведения к статье:**
> *Баймашкин Т. И., Высоцкий В. М., Карасев П. И.* «Исследование и оптимизация службы замкнутой программной среды `fapolicyd` в отечественных ОС ALT Server 11.1 и РЕД ОС 8»

*(English summary: Reproducible dual-VM benchmark suite, hardened allowlist rulesets, raw logs, and statistical/plotting scripts for evaluating the `fapolicyd` application allowlisting daemon on Russian Linux distributions **ALT Server 11.1** (`apt-rpm`, Linux 6.12) and **RED OS 8** (`dnf-rpm`, Linux 6.12) against FSTEC of Russia regulations — Orders No. 117, No. 21, and No. 239.)*

---

## Состав репозитория

```text
fapolicyd-research-vm/
├── data/
│   ├── requirements.csv          # 12 требований Т1–Т12 (приказы ФСТЭК № 117, № 21, № 239) и веса (k, i, a)
│   ├── coverage_matrix.csv       # Проектная матрица покрытия (Таблица 1 статьи)
│   ├── evasion_scenarios.csv     # Спецификация 30 основных сценариев S01–S30 (5 легитимных + 25 обходов)
│   └── rule_profiles.csv         # Профиль весов c_i, вероятностей p_i и рёбер конфликтов DAG (N=15, |E|=70)
├── rules/
│   ├── default_alt11.rules       # Штатный набор правил ALT Server 11.1 (fapolicyd 1.3.3-alt2)
│   ├── default_redos8.rules      # Штатный набор правил РЕД ОС 8 (fapolicyd 1.6-1.red80)
│   ├── hardened_pi0.rules        # Усиленный MIME-набор из 16 правил (исходный порядок pi_0, К1–К5, К7)
│   ├── hardened_dag_opt.rules    # Усиленный набор с оптимальной перестановкой на DAG (pi*, К6)
│   ├── hardened_strict.rules     # Универсальный строгий профиль EXT_STRICT (exe allowlist + trust=1 для uid=0)
│   └── trust_compat.csv          # Сводка особенностей совместимости rpmdb и libmagic
├── results/
│   ├── versions_vm.txt           # Паспорт двух ВМ стенда (Таблица 2)
│   ├── raw_rpmdb_alt.csv         # Выборка аудита FILEDIGESTS на ALT Server 11.1 (355 системных файлов)
│   ├── raw_rpmdb_redos.csv       # Выборка аудита FILEDIGESTS на РЕД ОС 8 (415 системных файлов)
│   ├── rpmdb_audit_summary.csv   # Сводка аудита пофайловых дайджестов rpmdb (Таблица 3)
│   ├── coverage_summary.csv      # Взвешенное проектное и фактическое покрытие требований Cov(L)
│   ├── rule_order_opt.csv        # Точное решение ДП O(N*2^N) перестановки правил на DAG (Рисунок 1)
│   ├── probe_findings.csv        # Сырые вердикты 300 проверок S01–S30 в 5 профилях политики (Таблица 4)
│   ├── probe_metrics.csv         # Сводные показатели TP, FP, FN, Prec, Rec, F1 по 5 профилям (Таблица 4)
│   ├── strict_verification.csv   # 24 вердикта дополнительных проверок V01–V06 (home/.cache + регрессия uid=0)
│   ├── perf_ofat_raw.csv         # Сырые замеры 420 зачётных серий контрбалансированного плана К1–К7 (Таблица 5)
│   ├── ofat_summary.csv          # Сводные средние, SD, медианы и 95 % ДИ конфигураций К1–К7 (Таблица 5)
│   ├── cache_curve.csv           # 9-точечная кривая кэша C in {16..8191} с простым C = 257 (Рисунок 3)
│   ├── queue_stress_raw.csv      # 50 сырых прогонов стресс-теста очереди q_size (5 блоков x 5 точек, 64 потока)
│   └── queue_stress_summary.csv  # Сводные средние ± SD отказов EPERM и задержки для q_size (Таблица 6)
├── logs/
│   ├── 01_alt11_rpmdb_no_sha256.txt      # Дамп предупреждений No SHA256 (23 815 записей MD5) на ALT 11.1
│   ├── 02_redos8_rpmdb_sha256.txt        # Дамп базы доверия SHA-256 (16 645 записей, algo=8) на РЕД ОС 8
│   └── 03_redos8_cache_stat_report.txt   # Отчёт телеметрии кэша fapolicyd 1.6 (равенство коллизий и вытеснений)
├── figures/
│   ├── fig1_dag_rules.png        # Рисунок 1 (верхняя аддитивная оценка на DAG, 300 DPI)
│   ├── fig2_ofat_latency.png     # Рисунок 2 (однофакторный бенчмарк К1–К7, 300 DPI)
│   └── fig3_cache_curve.png      # Рисунок 3 (зависимость h и задержки от obj_cache_size, 300 DPI)
├── scripts/
│   ├── reproduce_all.py          # Единый запуск всех расчётов, тестов и генерации рисунков 1–3
│   ├── rpmdb_audit.py            # Аудит rpmdb, ДИ Уилсона и точный тест Фишера (Таблица 3)
│   ├── coverage.py               # Взвешенное покрытие Cov(L) и точное ДП O(N*2^N) на DAG (Таблица 1, Рис. 1)
│   ├── analyze_results.py        # Статистика Таблиц 4–6 (включая блочный тест Фридмана и парный Холма B=6)
│   ├── plots.py                  # Отрисовка всех иллюстраций статьи в разрешении 300 DPI
│   ├── run_v9_probes.py          # Автоматизированный прогон S01–S30 (5 профилей) + V01–V06 по SSH на ВМ
│   ├── run_v8_ofat_unified.py    # Контрбалансированный OFAT-бенчмарк К1–К7 (B=6 блоков x 5 серий) и кривая кэша
│   └── run_v9_queue_stress.py    # 5-блочный стресс-тест внутренней очереди q_size при 64 рабочих потоках ОС
├── RUNBOOK.md                    # Инструкция по развёртыванию стенда в Oracle VirtualBox с нуля
├── requirements.txt
└── LICENSE
```

---

## Быстрое воспроизведение таблиц и графиков статьи (без запуска ВМ)

Все сырые стендовые данные уже включены в каталог `results/`. Для полной перепроверки всех таблиц, статистических критериев (как по сериям $n = 30$, так и по блочным средним $B = 6$) и перестроения Рисунков 1–3 выполните:

```bash
python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1

pip install -r requirements.txt
python scripts/reproduce_all.py
```

Скрипт последовательно воспроизводит:
1. **Таблицу 3** (`rpmdb_audit.py`): 355/355 MD5-записей на ALT Server 11.1 против 0/415 без SHA-256 на РЕД ОС 8 ($p = 5{,}80 \cdot 10^{-230}$).
2. **Таблицу 1 и Рисунок 1** (`coverage.py`): проектное покрытие `0,560 / 0,720 / 1,000` и точную оптимизацию на DAG ($N = 15$, $|E| = 70$, `413,76 → 337,77 мкс`, `-18,4 %`, 0 нарушений эквивалентности).
3. **Таблицу 4 и проверки `V01–V06`** (`analyze_results.py`): 300 вердиктов в 5 профилях + 24 контрольные проверки — универсальный профиль `EXT_STRICT` обеспечивает `F1 = 1,000` и покрытие `12/12` (`TP = 50/50`, `FP = 0`) на обеих ОС, перехватывая обходы из `home/` и `.cache/` и от `uid=0` без нарушения работы `rpm`, `apt-get`, `dnf` и `systemctl`.
4. **Таблицы 5 и 6** (`analyze_results.py`): тест Левена, ANOVA Уэлча ($F_W = 639{,}79$ и $1729{,}50$), критерий Фридмана по блокам ($\chi^2_F = 31{,}14$ и $28{,}50$), все $m = 21$ попарные сравнения с поправкой Холма – Бонферрони и 5-блочную сводку стресс-теста очереди `q_size` при 64 рабочих потоках ОС.
5. **Рисунки 1–3** (`plots.py`) в каталоге `figures/` (`300 DPI`).

---

## Повторный сбор данных на живых ВМ

Пошаговая инструкция по созданию и настройке двух изолированных ВМ Oracle VirtualBox (`ALT Server 11.1` на порту SSH `2221` и `РЕД ОС 8` на порту `2222`, по 2 vCPU, 4096 МБ ОЗУ, 40 ГБ VDI, `ext4`) приведена в файле [`RUNBOOK.md`](RUNBOOK.md).
