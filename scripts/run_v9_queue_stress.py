#!/usr/bin/env python3
"""
Многосерийный контрбалансированный стресс-тест внутренней межпоточной очереди fapolicyd (q_size, требование Т12)
при залповой нагрузке в 64 рабочих потока ОС (v9) на ALT Server 11.1 (порт 2221) и РЕД ОС 8 (порт 2222).

Для каждой точки q_size in {16, 32, 64, 256, 800} выполняется B = 5 сбалансированных блоков со сменой порядка
(итого 25 независимых запусков демона на каждую ОС), оцениваются среднее ± SD числа отказов EPERM,
среднее ± SD задержки (мкс), пиковая глубина очереди (Inter-thread max queue depth) и счётчик Denied accesses.

Сохраняет:
  - results/queue_stress_raw.csv     (50 строк: все сырые блоки)
  - results/queue_stress_summary.csv (10 строк: сводные средние ± SD для Таблицы 6 статьи)
"""
import csv
import json
import statistics
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "results"
OUT_DIR.mkdir(exist_ok=True)

VMS = [
    ("alt11", 2221),
    ("redos8", 2222),
]

REMOTE_QUEUE_STRESS_V9 = r"""
import concurrent.futures, errno, hashlib, json, os, re, shutil, signal, subprocess, sys, time
from pathlib import Path

BASE = sys.argv[1]

if not os.path.isdir("/etc/fapolicyd"):
    print(f"ERROR_NO_FAPOLICYD: На ВМ {BASE} отсутствует /etc/fapolicyd!", file=sys.stderr)
    sys.exit(2)

subprocess.run(["systemctl", "stop", "fapolicyd"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
subprocess.run(["pkill", "-9", "fapolicyd"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
for pf in ("/run/fapolicyd.pid", "/var/run/fapolicyd.pid"):
    try:
        os.unlink(pf)
    except OSError:
        pass

BACKUP_DIR = Path(f"/tmp/fap_backup_v9_qstress_{os.getpid()}")
shutil.copytree("/etc/fapolicyd", BACKUP_DIR, dirs_exist_ok=True)


def restore_fapolicyd():
    subprocess.run(["pkill", "-TERM", "fapolicyd"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.5)
    subprocess.run(["pkill", "-KILL", "fapolicyd"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if BACKUP_DIR.exists():
        shutil.copytree(BACKUP_DIR, "/etc/fapolicyd", dirs_exist_ok=True)
        shutil.rmtree(BACKUP_DIR, ignore_errors=True)
    for db in Path("/var/lib/fapolicyd").glob("*"):
        try:
            db.unlink()
        except OSError:
            pass


def ensure_watch_fs(conf_text):
    m = re.search(r"^watch_fs\s*=\s*(.*)$", conf_text, flags=re.M)
    required = ["ext2", "ext3", "ext4", "tmpfs", "xfs", "vfat", "iso9660"]
    if not m:
        return conf_text + "\nwatch_fs = " + ",".join(required) + "\n"
    cur = [x.strip() for x in m.group(1).split(",") if x.strip()]
    for fs in ("ext4", "xfs", "tmpfs"):
        if fs not in cur:
            cur.append(fs)
    return re.sub(r"^watch_fs\s*=.*$", "watch_fs = " + ",".join(cur), conf_text, flags=re.M)


def build_trust(trust_file, stress_dir):
    scan_dirs = [str(stress_dir)]
    if BASE == "alt11":
        scan_dirs = [
            "/bin", "/sbin", "/usr/bin", "/usr/sbin",
            "/lib64", "/usr/lib64", "/usr/lib/python3", "/usr/lib/systemd", "/usr/libexec",
            str(stress_dir),
        ]
    entries, seen = [], set()
    for d in scan_dirs:
        dp = Path(d)
        if not dp.exists():
            continue
        for root_dir, _, filenames in os.walk(dp, followlinks=False):
            for fn in filenames:
                fp = os.path.join(root_dir, fn)
                if fp in seen or os.path.islink(fp) or not os.path.isfile(fp):
                    continue
                seen.add(fp)
                try:
                    st = os.stat(fp)
                    h = hashlib.sha256(Path(fp).read_bytes()).hexdigest()
                    entries.append(f"{fp} {st.st_size} {h}")
                except OSError:
                    continue
    trust_file.write_text("\n".join(entries) + "\n", encoding="utf-8")
    os.chmod(trust_file, 0o644)


try:
    QDIR = Path("/opt/zps_test/qstress")
    if QDIR.exists():
        shutil.rmtree(QDIR, ignore_errors=True)
    QDIR.mkdir(parents=True, exist_ok=True)
    os.chmod(QDIR.parent, 0o755)
    os.chmod(QDIR, 0o777)

    block_txt = "#" + ("A" * 126) + "\n"
    body_txt = "#!/usr/bin/python3\n" + (block_txt * 2048)
    targets = []
    for i in range(1, 241):
        p = QDIR / f"heavy_script_{i:03d}.py"
        p.write_text(body_txt)
        os.chmod(p, 0o755)
        targets.append(str(p))

    trust_d = Path("/etc/fapolicyd/trust.d")
    trust_d.mkdir(parents=True, exist_ok=True)
    for old_tf in trust_d.glob("*.trust"):
        old_tf.unlink(missing_ok=True)
    build_trust(trust_d / "zps_qstress_v9.trust", QDIR)

    subprocess.run(["fagenrules", "--load"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    DEFAULT_CONF = ensure_watch_fs(Path("/etc/fapolicyd/fapolicyd.conf").read_text())

    Q_VALUES = [16, 32, 64, 256, 800]
    N_BLOCKS = 5
    out_rows = []

    for blk in range(N_BLOCKS):
        order = Q_VALUES[blk:] + Q_VALUES[:blk]
        for q_sz in order:
            conf = re.sub(r"^integrity\s*=.*", "integrity = sha256", DEFAULT_CONF, flags=re.M)
            conf = re.sub(r"^q_size\s*=.*", f"q_size = {q_sz}", conf, flags=re.M)
            conf = re.sub(r"^obj_cache_size\s*=.*", "obj_cache_size = 64", conf, flags=re.M)
            conf = re.sub(r"^trust\s*=.*", "trust = rpmdb,file", conf, flags=re.M)
            conf = re.sub(r"^do_stat_report\s*=.*", "do_stat_report = 1", conf, flags=re.M)
            conf = re.sub(r"^permissive\s*=.*", "permissive = 0", conf, flags=re.M)
            Path("/etc/fapolicyd/fapolicyd.conf").write_text(conf)
            os.chmod("/etc/fapolicyd/fapolicyd.conf", 0o644)

            for db in Path("/var/lib/fapolicyd").glob("*"):
                try:
                    db.unlink()
                except OSError:
                    pass

            subprocess.run(["pkill", "-9", "fapolicyd"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            for pf in ("/run/fapolicyd.pid", "/var/run/fapolicyd.pid"):
                try:
                    os.unlink(pf)
                except OSError:
                    pass

            log_path = Path(f"/tmp/fap_v9_qstress_{BASE}_{q_sz}_{blk}.log")
            with open(log_path, "w") as lf:
                proc = subprocess.Popen(["fapolicyd", "--debug"], stdout=lf, stderr=subprocess.STDOUT)

            for _ in range(120):
                time.sleep(0.5)
                if proc.poll() is not None:
                    break
                txt = log_path.read_text(errors="replace")
                if "Starting to listen for events" in txt or "Ready" in txt:
                    break

            burst_code = [
                "import concurrent.futures, errno, json, os, time",
                "os.setgid(65534); os.setuid(65534)",
                f"files = {json.dumps(targets)} * 4",
                "def hit(p):",
                "    try:",
                "        with open(p, 'rb') as fh:",
                "            fh.read(32)",
                "        return (0, 0)",
                "    except OSError as e:",
                "        if e.errno == errno.EPERM:",
                "            return (1, 0)",
                "        return (0, 1)",
                "t0 = time.perf_counter()",
                "with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:",
                "    pairs = list(ex.map(hit, files))",
                "dt_ms = (time.perf_counter() - t0) * 1000.0",
                "eperm = sum(a for a, _ in pairs)",
                "other = sum(b for _, b in pairs)",
                "print('QRES=' + json.dumps({'eperm': eperm, 'other': other, 'avg_us': dt_ms * 1000.0 / len(files)}))",
            ]
            r = subprocess.run(["python3", "-c", "\n".join(burst_code)], capture_output=True, text=True)
            qres = {"eperm": -1, "other": 0, "avg_us": 0.0}
            for line in r.stdout.splitlines():
                if line.startswith("QRES="):
                    qres = json.loads(line.split("=", 1)[1])

            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
            time.sleep(0.4)
            subprocess.run(["pkill", "-9", "fapolicyd"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            for pf in ("/run/fapolicyd.pid", "/var/run/fapolicyd.pid"):
                try:
                    os.unlink(pf)
                except OSError:
                    pass

            log_txt = log_path.read_text(errors="replace")
            log_path.unlink(missing_ok=True)
            m_q = re.search(r"Inter-thread max queue depth\s*(\d+)", log_txt)
            m_all = re.search(r"Allowed accesses:\s*(\d+)", log_txt)
            m_den = re.search(r"Denied accesses:\s*(\d+)", log_txt)
            out_rows.append({
                "os_name": BASE,
                "block": blk + 1,
                "workers": 64,
                "obj_cache_size": 64,
                "q_size": q_sz,
                "max_queue_depth": int(m_q.group(1)) if m_q else 0,
                "avg_latency_us": round(qres["avg_us"], 2),
                "eperm_errors": qres["eperm"],
                "other_errors": qres["other"],
                "daemon_allowed": int(m_all.group(1)) if m_all else 0,
                "daemon_denied": int(m_den.group(1)) if m_den else 0,
            })

    print("=== QSTRESS_V9_JSON ===")
    print(json.dumps(out_rows))

finally:
    restore_fapolicyd()
"""


def run_vm(base: str, port: int):
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
           "-p", str(port), "root@127.0.0.1", "python3", "-", base]
    print(f"--> Стресс-прогон очереди q_size (5 блоков x 5 точек, 64 потока) на {base} (порт {port})...", flush=True)
    p = subprocess.run(cmd, input=REMOTE_QUEUE_STRESS_V9, text=True, capture_output=True)
    if p.returncode != 0 or "=== QSTRESS_V9_JSON ===" not in p.stdout:
        print("STDERR:", p.stderr[-1500:])
        print("STDOUT:", p.stdout[-1500:])
        raise RuntimeError(f"Ошибка на {base}, rc={p.returncode}")
    return json.loads(p.stdout.split("=== QSTRESS_V9_JSON ===", 1)[1].strip().splitlines()[0])


def main():
    raw_rows = []
    for base, port in VMS:
        raw_rows.extend(run_vm(base, port))

    raw_rows.sort(key=lambda r: (r["os_name"], r["q_size"], r["block"]))
    raw_path = OUT_DIR / "queue_stress_raw.csv"
    with open(raw_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(raw_rows[0].keys()))
        w.writeheader()
        w.writerows(raw_rows)

    summary_rows = []
    print("\n=== Сводка стресс-теста очереди (n = 5 серий на точку, 64 потока, 960 открытий) ===")
    for base in ("alt11", "redos8"):
        for q_sz in (16, 32, 64, 256, 800):
            sub = [r for r in raw_rows if r["os_name"] == base and r["q_size"] == q_sz]
            ep = [r["eperm_errors"] for r in sub]
            lat = [r["avg_latency_us"] for r in sub]
            md_max = max(r["max_queue_depth"] for r in sub)
            den_sum = sum(r["daemon_denied"] for r in sub)
            row_s = {
                "os_name": base,
                "q_size": q_sz,
                "n_runs": len(sub),
                "max_queue_depth": md_max,
                "eperm_mean": round(statistics.mean(ep), 1),
                "eperm_sd": round(statistics.stdev(ep), 1) if len(ep) > 1 else 0.0,
                "eperm_pct_mean": round(statistics.mean(ep) * 100.0 / 960.0, 1),
                "latency_mean_us": round(statistics.mean(lat), 2),
                "latency_sd_us": round(statistics.stdev(lat), 2) if len(lat) > 1 else 0.0,
                "daemon_denied": den_sum,
            }
            summary_rows.append(row_s)
            print(
                f"  {base:6s} q_size={q_sz:3d}: max_depth={md_max:2d}, "
                f"EPERM={row_s['eperm_mean']:5.1f}±{row_s['eperm_sd']:4.1f} ({row_s['eperm_pct_mean']:4.1f}%), "
                f"avg={row_s['latency_mean_us']:6.2f}±{row_s['latency_sd_us']:5.2f} мкс, denied={den_sum}"
            )

    sum_path = OUT_DIR / "queue_stress_summary.csv"
    with open(sum_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(summary_rows[0].keys()))
        w.writeheader()
        w.writerows(summary_rows)
    print(f"Сохранено: {raw_path} и {sum_path}")


if __name__ == "__main__":
    main()
