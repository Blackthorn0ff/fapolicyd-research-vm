#!/usr/bin/env python3
"""
Единый скрипт воспроизведения всех таблиц (Таблицы 1, 3, 4, 5), статистических критериев
и иллюстраций (Рисунки 1–3, 300 DPI) статьи из сырых стендовых данных в results/.
"""
import subprocess
import sys
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent

for script in ("rpmdb_audit.py", "coverage.py", "analyze_results.py", "plots.py"):
    print("\n" + "=" * 76 + f"\n>>> Запуск {script}\n" + "=" * 76, flush=True)
    rc = subprocess.call([sys.executable, "-B", str(SCRIPTS / script)])
    if rc != 0:
        sys.exit(rc)

print("\nВсе расчёты, статистические проверки и рисунки 1–3 успешно воспроизведены.")
