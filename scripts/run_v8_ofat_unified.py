#!/usr/bin/env python3
"""
Единый сбалансированный блочный бенчмарк v8 для ВСЕХ 7 конфигураций К1–К7 + 9 точек кривой кэша
на ALT Server 11.1 (порт 2221) и РЕД ОС 8 (порт 2222).

Ключевое отличие от v6:
  - ВСЕ 7 конфигураций (К1..К7) прогоняются по строго единому протоколу:
    6 сбалансированных циклических блоков x (2 прогревочных + 5 зачётных серий) = 30 зачётных серий
    и ровно 6 перезапусков демона на каждую конфигурацию!
  - Полностью устраняет разницу кумулятивных счётчиков h и вытеснений между К1–К3 и К4–К7 в Таблице 5.

Сохраняет:
  - results/perf_ofat_raw.csv
  - results/cache_curve.csv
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

REMOTE_OFAT_UNIFIED = r"""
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

BACKUP_DIR = Path(f"/tmp/fap_backup_v8_ofat_{os.getpid()}")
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


def normalize_lang_line(default_rules):
    lang_line = next((l.strip() for l in default_rules.splitlines() if l.strip().startswith("%languages=")), "")
    if not lang_line:
        return "%languages=application/x-bytecode.python,text/x-python,text/x-script.python,text/x-awk,text/x-gawk,text/x-perl"
    for extra in ("text/x-python", "text/x-script.python", "application/x-bytecode.python", "text/x-awk", "text/x-gawk"):
        if extra not in lang_line:
            lang_line += "," + extra
    return lang_line


def build_bench_trust(trust_file, bench_dir):
    scan_dirs = [str(bench_dir)]
    if BASE == "alt11":
        scan_dirs = [
            "/bin", "/sbin", "/usr/bin", "/usr/sbin",
            "/lib64", "/usr/lib64", "/usr/lib/python3", "/usr/libexec",
            str(bench_dir),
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
                    h = hashlib.sha256()
                    with open(fp, "rb") as fh:
                        for chunk in iter(lambda: fh.read(65536), b""):
                            h.update(chunk)
                    entries.append(f"{fp} {st.st_size} {h.hexdigest()}")
                except OSError:
                    continue
    trust_file.write_text("\n".join(entries) + "\n", encoding="utf-8")
    os.chmod(trust_file, 0o644)


try:
    ZPS = Path("/opt/zps_test/bench")
    if ZPS.exists():
        shutil.rmtree(ZPS, ignore_errors=True)
    ZPS.mkdir(parents=True, exist_ok=True)
    os.chmod(ZPS.parent, 0o755)
    os.chmod(ZPS, 0o777)

    elf_src = next((p for p in ("/usr/bin/id", "/usr/bin/true", "/bin/true") if os.path.isfile(p)), None)
    py_real = os.path.realpath(shutil.which("python3") or "/usr/bin/python3")

    N_FILES = 180
    files = []
    for i in range(1, N_FILES + 1):
        if i % 5 == 0 and elf_src:
            p = ZPS / f"trusted_bin_{i:03d}"
            shutil.copy2(elf_src, p)
            os.chmod(p, 0o755)
            files.append(("exec", str(p)))
        else:
            p = ZPS / f"trusted_obj_{i:03d}.py"
            payload = f"#!/usr/bin/python3\n# file {i}\n" + ("#" + "x" * 78 + "\n") * 800
            p.write_text(payload)
            os.chmod(p, 0o755)
            files.append(("open", str(p)))

    trust_d = Path("/etc/fapolicyd/trust.d")
    trust_d.mkdir(parents=True, exist_ok=True)
    for old_tf in trust_d.glob("*.trust"):
        old_tf.unlink(missing_ok=True)
    build_bench_trust(trust_d / "zps_bench_v8.trust", ZPS)

    compiled_path = Path("/etc/fapolicyd/compiled.rules")
    if not compiled_path.exists():
        subprocess.run(["fagenrules", "--load"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    DEFAULT_RULES = compiled_path.read_text()
    DEFAULT_CONF = ensure_watch_fs(Path("/etc/fapolicyd/fapolicyd.conf").read_text())
    lang_line = normalize_lang_line(DEFAULT_RULES)

    pi0_list = [
        "deny_audit perm=execute all : dir=/var/tmp/ trust=0",
        "allow perm=any uid=0 trust=1 : all",
        "allow perm=open exe=/usr/bin/rpm : all",
        "allow perm=open exe=/usr/bin/apt-get : all",
        f"allow perm=open exe={py_real} comm=dnf : all",
        "deny_audit perm=any pattern=ld_so : all",
        "deny_audit perm=any all : ftype=application/x-bad-elf",
        "allow perm=open all : ftype=application/x-sharedlib trust=1",
        "deny_audit perm=open all : ftype=application/x-sharedlib",
        "allow perm=execute all : trust=1",
        "allow perm=open all : ftype=%languages trust=1",
        "deny_audit perm=any all : ftype=%languages",
        "allow perm=any all : ftype=text/x-shellscript trust=1",
        "deny_audit perm=any all : ftype=text/x-shellscript",
        "deny_audit perm=execute all : all",
        "allow perm=open all : all",
    ]
    HARDENED_PI0 = "\n".join([lang_line] + pi0_list) + "\n"

    opt_list = [
        "deny_audit perm=execute all : dir=/var/tmp/ trust=0",
        "allow perm=any uid=0 trust=1 : all",
        "allow perm=open exe=/usr/bin/rpm : all",
        "allow perm=open exe=/usr/bin/apt-get : all",
        f"allow perm=open exe={py_real} comm=dnf : all",
        "deny_audit perm=any pattern=ld_so : all",
        "allow perm=open all : ftype=application/x-sharedlib trust=1",
        "deny_audit perm=any all : ftype=application/x-bad-elf",
        "allow perm=execute all : trust=1",
        "allow perm=open all : ftype=%languages trust=1",
        "allow perm=any all : ftype=text/x-shellscript trust=1",
        "deny_audit perm=any all : ftype=text/x-shellscript",
        "deny_audit perm=execute all : all",
        "deny_audit perm=any all : ftype=%languages",
        "deny_audit perm=open all : ftype=application/x-sharedlib",
        "allow perm=open all : all",
    ]
    OPT_RULES = "\n".join([lang_line] + opt_list) + "\n"

    s_zipf = 0.88
    raw_w = [1.0 / ((k + 1) ** s_zipf) for k in range(N_FILES)]
    w_sum = sum(raw_w)
    zipf_probs = [w / w_sum for w in raw_w]
    WORKLOAD = []
    for rank in range(N_FILES):
        cnt = max(1, int(round(360 * zipf_probs[rank])))
        WORKLOAD.extend([files[rank]] * cnt)
    WORKLOAD = [WORKLOAD[(i * 37) % len(WORKLOAD)] for i in range(len(WORKLOAD))]

    def parse_stats(log_text):
        def gi(pat):
            m = re.search(pat, log_text)
            return int(m.group(1)) if m else 0
        return {
            "hits": gi(r"Object hits:\s*(\d+)"),
            "misses": gi(r"Object misses:\s*(\d+)"),
            "evictions": gi(r"Object evictions:\s*(\d+)"),
            "collisions": gi(r"Object collisions:\s*(\d+)"),
            "slots_in_use": gi(r"Object slots in use:\s*(\d+)"),
            "max_queue": gi(r"Inter-thread max queue depth\s*(\d+)"),
            "allowed": gi(r"Allowed accesses:\s*(\d+)"),
            "denied": gi(r"Denied accesses:\s*(\d+)"),
        }

    def run_session(rules_txt, integ, q_size, c_size, n_reps=5, warmup=2):
        compiled_path.write_text(rules_txt)
        os.chmod(compiled_path, 0o644)
        conf = re.sub(r"^integrity\s*=.*", f"integrity = {integ}", DEFAULT_CONF, flags=re.M)
        conf = re.sub(r"^q_size\s*=.*", f"q_size = {q_size}", conf, flags=re.M)
        conf = re.sub(r"^obj_cache_size\s*=.*", f"obj_cache_size = {c_size}", conf, flags=re.M)
        conf = re.sub(r"^trust\s*=.*", "trust = rpmdb,file", conf, flags=re.M)
        conf = re.sub(r"^do_stat_report\s*=.*", "do_stat_report = 1", conf, flags=re.M)
        conf = re.sub(r"^detailed_report\s*=.*", "detailed_report = 1", conf, flags=re.M)
        conf = re.sub(r"^permissive\s*=.*", "permissive = 0", conf, flags=re.M)
        Path("/etc/fapolicyd/fapolicyd.conf").write_text(conf)
        os.chmod("/etc/fapolicyd/fapolicyd.conf", 0o644)

        for db in Path("/var/lib/fapolicyd").glob("*"):
            try:
                db.unlink()
            except OSError:
                pass

        log_path = Path(f"/tmp/fap_v8_ofat_{BASE}.log")
        with open(log_path, "w") as lf:
            proc = subprocess.Popen(["timeout", "240", "fapolicyd", "--debug"], stdout=lf, stderr=subprocess.STDOUT)

        for _ in range(50):
            time.sleep(0.5)
            if proc.poll() is not None:
                break
            txt = log_path.read_text(errors="replace")
            if "Starting to listen for events" in txt or "Ready" in txt:
                break

        rep_lines = [
            "import concurrent.futures, json, os, subprocess, time",
            "os.setgid(65534); os.setuid(65534)",
            f"workload = {json.dumps(WORKLOAD)}",
            "def step(item):",
            "    kind, path = item",
            "    if kind == 'exec':",
            "        subprocess.run([path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)",
            "    else:",
            "        with open(path, 'rb') as fh:",
            "            fh.read(16)",
            "def one_pass():",
            "    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:",
            "        list(ex.map(step, workload))",
            f"for _ in range({warmup}):",
            "    one_pass()",
            "res = []",
            f"for rep in range(1, {n_reps} + 1):",
            "    t0 = time.perf_counter()",
            "    one_pass()",
            "    dt_ms = (time.perf_counter() - t0) * 1000.0",
            "    res.append((rep, dt_ms, dt_ms * 1000.0 / len(workload)))",
            "print('REPS_JSON=' + json.dumps(res))",
        ]
        p = subprocess.run(["python3", "-c", "\n".join(rep_lines)], capture_output=True, text=True)
        reps = []
        for line in p.stdout.splitlines():
            if line.startswith("REPS_JSON="):
                reps = json.loads(line.split("=", 1)[1])

        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=6)
        except subprocess.TimeoutExpired:
            proc.kill()
        time.sleep(0.5)

        return reps, parse_stats(log_path.read_text(errors="replace"))

    # Pre-warm page cache & CPU
    run_session(HARDENED_PI0, "sha256", 800, 8191, n_reps=1, warmup=2)

    CFGS = [
        ("K1_NONE_8191",   "pi_0",   HARDENED_PI0, "none",   800, 8191),
        ("K2_SIZE_8191",   "pi_0",   HARDENED_PI0, "size",   800, 8191),
        ("K3_SHA_8191",    "pi_0",   HARDENED_PI0, "sha256", 800, 8191),
        ("K4_SHA_1024",    "pi_0",   HARDENED_PI0, "sha256", 800, 1024),
        ("K5_SHA_128",     "pi_0",   HARDENED_PI0, "sha256", 800, 128),
        ("K6_SHA_128_OPT", "pi_opt", OPT_RULES,    "sha256", 800, 128),
        ("K7_SHA_128_Q64", "pi_0",   HARDENED_PI0, "sha256", 64,  128),
    ]
    cfg_dict = {c[0]: c for c in CFGS}
    cfg_ids = [c[0] for c in CFGS]

    raw_by_cfg = {cid: [] for cid in cfg_ids}
    totals = {cid: {"hits": 0, "misses": 0, "evictions": 0, "collisions": 0,
                    "slots_in_use": 0, "max_queue": 0, "allowed": 0, "denied": 0}
              for cid in cfg_ids}

    # 6 counterbalanced cyclic blocks x 5 measured series = 30 series per config (strictly identical protocol!)
    for blk in range(6):
        shifted = cfg_ids[blk:] + cfg_ids[:blk]
        if blk % 2 == 1:
            shifted = list(reversed(shifted))
        for cid in shifted:
            _, order_lbl, r_txt, integ, q_sz, c_sz = cfg_dict[cid]
            reps, st = run_session(r_txt, integ, q_sz, c_sz, n_reps=5, warmup=2)
            for k in ("hits", "misses", "evictions", "collisions", "allowed", "denied"):
                totals[cid][k] += st[k]
            totals[cid]["max_queue"] = max(totals[cid]["max_queue"], st["max_queue"])
            totals[cid]["slots_in_use"] = max(totals[cid]["slots_in_use"], st["slots_in_use"])
            for _, batch_ms, avg_us in reps:
                raw_by_cfg[cid].append((batch_ms, avg_us))

    perf_rows = []
    for cid, order_lbl, _, integ, q_sz, c_sz in CFGS:
        tot = totals[cid]
        denom = tot["hits"] + tot["misses"]
        hr = tot["hits"] / denom if denom > 0 else 0.0
        for run_id, (batch_ms, avg_us) in enumerate(raw_by_cfg[cid], start=1):
            perf_rows.append({
                "os_name": BASE, "config_id": cid, "rule_order": order_lbl,
                "integrity": integ, "q_size": q_sz, "obj_cache_size": c_sz,
                "run_id": run_id, "avg_latency_us": round(avg_us, 2),
                "batch_ms": round(batch_ms, 2), "cache_hit_ratio": round(hr, 4),
                "max_queue_depth": tot["max_queue"], "obj_hits": tot["hits"],
                "obj_misses": tot["misses"], "obj_evictions": tot["evictions"],
                "obj_collisions": tot["collisions"], "obj_slots_in_use": tot["slots_in_use"],
                "allowed": tot["allowed"], "denied": tot["denied"],
            })

    # Also collect 9-point cache curve on the exact same bench files (no inode churn!)
    CACHE_GRID = [16, 32, 64, 128, 256, 257, 512, 1024, 8191]
    cache_rows = []
    for c_sz in CACHE_GRID:
        reps, st = run_session(HARDENED_PI0, "sha256", 800, c_sz, n_reps=10, warmup=2)
        denom = st["hits"] + st["misses"]
        hr = st["hits"] / denom if denom > 0 else 0.0
        lat = sum(x[2] for x in reps) / len(reps) if reps else 0.0
        cache_rows.append({
            "os_name": BASE, "obj_cache_size": c_sz, "hit_ratio_emp": round(hr, 4),
            "hits": st["hits"], "misses": st["misses"], "evictions": st["evictions"],
            "collisions": st["collisions"], "slots_in_use": st["slots_in_use"],
            "max_queue_depth": st["max_queue"], "latency_us": round(lat, 2),
            "denied": st["denied"],
        })

    print("=== OFAT_V8_JSON ===")
    print(json.dumps({"perf": perf_rows, "cache": cache_rows}))

finally:
    restore_fapolicyd()
"""


def run_vm(base: str, port: int):
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
           "-p", str(port), "root@127.0.0.1", "python3", "-", base]
    print(f"--> Сбалансированный прогон всех К1–К7 (6 блоков x 5 серий) + кривая кэша на {base} (порт {port})...", flush=True)
    p = subprocess.run(cmd, input=REMOTE_OFAT_UNIFIED, text=True, capture_output=True)
    if p.returncode != 0 or "=== OFAT_V8_JSON ===" not in p.stdout:
        print("STDERR:", p.stderr[-1500:])
        print("STDOUT:", p.stdout[-1500:])
        raise RuntimeError(f"Ошибка на {base}, rc={p.returncode}")
    return json.loads(p.stdout.split("=== OFAT_V8_JSON ===", 1)[1].strip().splitlines()[0])


def main():
    all_perf, all_cache = [], []
    for base, port in VMS:
        res = run_vm(base, port)
        all_perf.extend(res["perf"])
        all_cache.extend(res["cache"])

    perf_path = OUT_DIR / "perf_ofat_raw.csv"
    with open(perf_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(all_perf[0].keys()))
        w.writeheader()
        w.writerows(all_perf)

    cache_path = OUT_DIR / "cache_curve.csv"
    with open(cache_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(all_cache[0].keys()))
        w.writeheader()
        w.writerows(all_cache)

    print(f"Сохранено: {perf_path} ({len(all_perf)} строк) и {cache_path} ({len(all_cache)} строк)")


if __name__ == "__main__":
    main()
