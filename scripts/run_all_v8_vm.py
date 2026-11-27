#!/usr/bin/env python3
"""
Мастер-скрипт полного перезапуска всех улучшенных стендовых испытаний v8 на живых ВМ
(ALT Server 11.1 на порту 2221 и РЕД ОС 8 на порту 2222) с последующим пересчётом
всех статистических таблиц и перерисовкой графиков 1–3 (300 DPI).
"""
import subprocess
import sys
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent

STEPS = [
    ("1/4. 30 сценариев x 5 профилей (включая EXT_STRICT)", "run_v8_probes.py"),
    ("2/4. Единый сбалансированный OFAT-бенчмарк К1–К7 + кривая кэша", "run_v8_ofat_unified.py"),
    ("3/4. Стресс-тест очереди буферизации q_size (64 потока)", "run_v8_queue_stress.py"),
    ("4/4. Пересчёт всех таблиц 1–5 и генерация рисунков 1–3 (300 DPI)", "reproduce_all.py"),
]

for title, script in STEPS:
    print("\n" + "#" * 78 + f"\n# {title} ({script})\n" + "#" * 78, flush=True)
    rc = subprocess.call([sys.executable, "-B", str(SCRIPTS / script)])
    if rc != 0:
        print(f"\nОШИБКА на шаге {script} (код {rc}). Проверьте доступность SSH портов 2221 и 2222.")
        sys.exit(rc)

print("\nВСЕ ЭТАПЫ ПЕРЕДЕЛКИ СТЕНДА V8 УСПЕШНО ЗАВЕРШЕНЫ!")
