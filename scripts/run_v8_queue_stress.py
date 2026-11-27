#!/usr/bin/env python3
"""
Стресс-тест межпоточной очереди буферизации fanotify (q_size, требование Т12) при пиковой нагрузке (v8)
на ALT Server 11.1 (порт 2221) и РЕД ОС 8 (порт 2222).

Генерирует одновременный поток из 64 параллельных воркеров по 240 крупным файлам (~256 КБ)
при дефицитном кэше obj_cache_size = 64 и integrity = sha256 (вынуждая пересчёт SHA-256 на каждом промахе)
для q_size in {16, 32, 64, 256, 800}. Фиксирует пиковую глубину очереди (Inter-thread max queue depth),
среднюю задержку и возможные отказы при переполнении.

Сохраняет: results/queue_stress.csv
"""
import csv
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "results"
OUT_DIR.mkdir(exist_ok=True)

VMS = [
    ("alt11", 2221),
    ("redos8", 2222),
]

REMOTE_QUEUE_STRESS = r"""
import concurrent.futures, hashlib, json, os, re, shutil, signal, subprocess, sys, time
from pathlib import Path

BASE = sys.argv[1]

subprocess.run(["systemctl", "stop", "fapolicyd"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
subprocess.run(["pkill", "-9", "fapolicyd"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
for pf in ("/run/fapolicyd.pid", "/var/run/fapolicyd.pid"):
    try:
        os.unlink(pf)
    except OSError:
        pass

BACKUP_DIR = Path(f"/tmp/fap_backup_v8_qstress_{os.getpid()}")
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
        scan_dirs = ["/bin", "/sbin", "/usr/bin", "/usr/sbin", "/lib64", "/usr/lib64", "/usr/lib/python3", str(stress_dir)]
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

    # 240 files of ~256 KB each so SHA-256 on cache miss takes tangible CPU/IO time
    block = "#" + ("A" * 126) + "\n"
    body_txt = "#!/usr/bin/python3\n" + (block * 2048)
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
    build_trust(trust_d / "zps_qstress_v8.trust", QDIR)

    compiled_path = Path("/etc/fapolicyd/compiled.rules")
    if not compiled_path.exists():
        subprocess.run(["fagenrules", "--load"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    DEFAULT_CONF = ensure_watch_fs(Path("/etc/fapolicyd/fapolicyd.conf").read_text())

    out_rows = []
    for q_sz in (16, 32, 64, 256, 800):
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

        log_path = Path(f"/tmp/fap_v8_qstress_{BASE}_{q_sz}.log")
        with open(log_path, "w") as lf:
            proc = subprocess.Popen(["timeout", "180", "fapolicyd", "--debug"], stdout=lf, stderr=subprocess.STDOUT)

        for _ in range(50):
            time.sleep(0.5)
            if proc.poll() is not None:
                break
            txt = log_path.read_text(errors="replace")
            if "Starting to listen for events" in txt or "Ready" in txt:
                break

        burst_code = [
            "import concurrent.futures, json, os, time",
            "os.setgid(65534); os.setuid(65534)",
            f"files = {json.dumps(targets)} * 4",
            "errors = 0",
            "def hit(p):",
            "    try:",
            "        with open(p, 'rb') as fh:",
            "            fh.read(32)",
            "        return 0",
            "    except OSError:",
            "        return 1",
            "t0 = time.perf_counter()",
            "with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:",
            "    errs = sum(ex.map(hit, files))",
            "dt_ms = (time.perf_counter() - t0) * 1000.0",
            "print('QRES=' + json.dumps({'errs': errs, 'avg_us': dt_ms * 1000.0 / len(files)}))",
        ]
        r = subprocess.run(["python3", "-c", "\n".join(burst_code)], capture_output=True, text=True)
        qres = {"errs": -1, "avg_us": 0.0}
        for line in r.stdout.splitlines():
            if line.startswith("QRES="):
                qres = json.loads(line.split("=", 1)[1])

        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=6)
        except subprocess.TimeoutExpired:
            proc.kill()
        time.sleep(0.5)

        log_txt = log_path.read_text(errors="replace")
        m_q = re.search(r"Inter-thread max queue depth\s*(\d+)", log_txt)
        m_den = re.search(r"Denied accesses:\s*(\d+)", log_txt)
        out_rows.append({
            "os_name": BASE,
            "workers": 64,
            "obj_cache_size": 64,
            "q_size": q_sz,
            "max_queue_depth": int(m_q.group(1)) if m_q else 0,
            "avg_latency_us": round(qres["avg_us"], 2),
            "client_errors": qres["errs"],
            "daemon_denied": int(m_den.group(1)) if m_den else 0,
        })

    print("=== QSTRESS_V8_JSON ===")
    print(json.dumps(out_rows))

finally:
    restore_fapolicyd()
"""


def run_vm(base: str, port: int):
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
           "-p", str(port), "root@127.0.0.1", "python3", "-", base]
    print(f"--> Стресс-прогон очереди q_size (64 потока) на {base} (порт {port})...", flush=True)
    p = subprocess.run(cmd, input=REMOTE_QUEUE_STRESS, text=True, capture_output=True)
    if p.returncode != 0 or "=== QSTRESS_V8_JSON ===" not in p.stdout:
        print("STDERR:", p.stderr[-1500:])
        print("STDOUT:", p.stdout[-1500:])
        raise RuntimeError(f"Ошибка на {base}, rc={p.returncode}")
    return json.loads(p.stdout.split("=== QSTRESS_V8_JSON ===", 1)[1].strip().splitlines()[0])


def main():
    rows = []
    for base, port in VMS:
        rows.extend(run_vm(base, port))

    out_path = OUT_DIR / "queue_stress.csv"
    with open(out_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    print(f"\n=== Результаты стресс-теста очереди (64 потока, C = 64, sha256) ===")
    for r in rows:
        print(f"  {r['os_name']:6s} q_size={r['q_size']:3d}: max_depth={r['max_queue_depth']:3d}, "
              f"avg={r['avg_latency_us']:7.2f} мкс, client_err={r['client_errors']}, denied={r['daemon_denied']}")
    print(f"Сохранено: {out_path}")


if __name__ == "__main__":
    main()
