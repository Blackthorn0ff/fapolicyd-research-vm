#!/usr/bin/env python3
"""
Counterbalanced (all 6 permutations) round-robin re-run of K1 (none), K2 (size),
and K3 (sha256) at default obj_cache_size=8191, q_size=800, pi_0, workers=4
on ALT Server 11.1 (port 2221) and RED OS 8 (port 2222).

Eliminates block-order and cold-start bias:
- Performs a system warm-up pass before timing starts.
- Runs all 6 permutations of (K1, K2, K3) x 5 measured reps = 30 reps per config.
- Waits explicitly for fapolicyd readiness ("Starting to listen for events").
- Saves results_v5/perf_k123_interleaved.csv and merges into results_v5/perf_raw_v6.csv
  (keeping K4..K7 intact from results_v5/perf_raw_v5.csv).
"""
import csv
import json
import shutil
import statistics
import subprocess
from pathlib import Path

VMS = [
    ("alt11", 2221),
    ("redos8", 2222),
]

OUT_DIR = Path(__file__).resolve().parent.parent / "results"
OUT_DIR.mkdir(exist_ok=True)

REMOTE_INTERLEAVED = r"""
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

BACKUP_DIR = Path(f"/tmp/fap_backup_v6_rr_{os.getpid()}")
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
            "/lib64", "/usr/lib64", "/usr/lib/python3",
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
    build_bench_trust(trust_d / "zps_bench_v6.trust", ZPS)

    compiled_path = Path("/etc/fapolicyd/compiled.rules")
    if not compiled_path.exists():
        subprocess.run(["fagenrules", "--load"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    DEFAULT_RULES = compiled_path.read_text()
    DEFAULT_CONF = ensure_watch_fs(Path("/etc/fapolicyd/fapolicyd.conf").read_text())
    lang_line = normalize_lang_line(DEFAULT_RULES)

    std_hardened_list = [
        "deny_audit perm=execute all : dir=/var/tmp/ trust=0",
        "allow perm=any uid=0 trust=1 : all",
        "allow perm=open exe=/usr/bin/rpm : all",
        "allow perm=open exe=/usr/bin/apt-get : all",
        "allow perm=open exe=/usr/bin/python3 comm=dnf : all",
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
    HARDENED_PI0 = "\n".join([lang_line] + std_hardened_list) + "\n"
    compiled_path.write_text(HARDENED_PI0)
    os.chmod(compiled_path, 0o644)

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

    def run_block(integ, n_reps=5, warmup=2):
        conf = re.sub(r"^integrity\s*=.*", f"integrity = {integ}", DEFAULT_CONF, flags=re.M)
        conf = re.sub(r"^q_size\s*=.*", "q_size = 800", conf, flags=re.M)
        conf = re.sub(r"^obj_cache_size\s*=.*", "obj_cache_size = 8191", conf, flags=re.M)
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

        log_path = Path(f"/tmp/fap_v6_rr_{BASE}_{integ}.log")
        with open(log_path, "w") as lf:
            proc = subprocess.Popen(["timeout", "180", "fapolicyd", "--debug"], stdout=lf, stderr=subprocess.STDOUT)

        ready = False
        for _ in range(50):
            time.sleep(0.5)
            if proc.poll() is not None:
                break
            txt = log_path.read_text(errors="replace")
            if "Starting to listen for events" in txt or "Ready" in txt:
                ready = True
                break
        if not ready:
            time.sleep(2.0)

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

        log_txt = log_path.read_text(errors="replace")
        return reps, parse_stats(log_txt)

    # Pre-warm OS page cache & CPU before any timed cycle
    run_block("sha256", n_reps=1, warmup=2)

    # All 6 permutations of (K1_NONE_8191, K2_SIZE_8191, K3_SHA_8191) -> 6 x 5 = 30 reps each
    CFG_MAP = {
        "K1_NONE_8191": "none",
        "K2_SIZE_8191": "size",
        "K3_SHA_8191":  "sha256",
    }
    PERMS = [
        ("K1_NONE_8191", "K2_SIZE_8191", "K3_SHA_8191"),
        ("K2_SIZE_8191", "K3_SHA_8191", "K1_NONE_8191"),
        ("K3_SHA_8191",  "K1_NONE_8191", "K2_SIZE_8191"),
        ("K1_NONE_8191", "K3_SHA_8191", "K2_SIZE_8191"),
        ("K2_SIZE_8191", "K1_NONE_8191", "K3_SHA_8191"),
        ("K3_SHA_8191",  "K2_SIZE_8191", "K1_NONE_8191"),
    ]

    raw_by_cfg = {k: [] for k in CFG_MAP}
    totals_by_cfg = {k: {"hits": 0, "misses": 0, "evictions": 0, "collisions": 0,
                         "slots_in_use": 0, "max_queue": 0, "allowed": 0, "denied": 0}
                     for k in CFG_MAP}

    for cycle_idx, order in enumerate(PERMS, start=1):
        for cfg_id in order:
            integ = CFG_MAP[cfg_id]
            reps, st = run_block(integ, n_reps=5, warmup=2)
            for k in ("hits", "misses", "evictions", "collisions", "allowed", "denied"):
                totals_by_cfg[cfg_id][k] += st[k]
            totals_by_cfg[cfg_id]["max_queue"] = max(totals_by_cfg[cfg_id]["max_queue"], st["max_queue"])
            totals_by_cfg[cfg_id]["slots_in_use"] = max(totals_by_cfg[cfg_id]["slots_in_use"], st["slots_in_use"])
            for _, batch_ms, avg_us in reps:
                raw_by_cfg[cfg_id].append((cycle_idx, batch_ms, avg_us))

    out_rows = []
    for cfg_id in ("K1_NONE_8191", "K2_SIZE_8191", "K3_SHA_8191"):
        tot = totals_by_cfg[cfg_id]
        denom = tot["hits"] + tot["misses"]
        hr = tot["hits"] / denom if denom > 0 else 0.0
        for run_id, (cycle_idx, batch_ms, avg_us) in enumerate(raw_by_cfg[cfg_id], start=1):
            out_rows.append({
                "os_name": BASE, "config_id": cfg_id, "rule_order": "pi_0",
                "integrity": CFG_MAP[cfg_id], "q_size": 800, "obj_cache_size": 8191,
                "run_id": run_id, "avg_latency_us": round(avg_us, 2),
                "batch_ms": round(batch_ms, 2), "cache_hit_ratio": round(hr, 4),
                "max_queue_depth": tot["max_queue"], "obj_hits": tot["hits"],
                "obj_misses": tot["misses"], "obj_evictions": tot["evictions"],
                "obj_collisions": tot["collisions"], "obj_slots_in_use": tot["slots_in_use"],
                "allowed": tot["allowed"], "denied": tot["denied"],
            })

    print("=== RR_JSON_START ===")
    print(json.dumps(out_rows))

finally:
    restore_fapolicyd()
"""


def run_vm(base, port):
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
           "-p", str(port), "root@127.0.0.1", "python3", "-", base]
    print(f"--> Running counterbalanced K1-K3 (6 perms x 5 reps) on {base} (port {port})...", flush=True)
    p = subprocess.run(cmd, input=REMOTE_INTERLEAVED, text=True, capture_output=True)
    if p.returncode != 0 or "=== RR_JSON_START ===" not in p.stdout:
        print("STDERR:", p.stderr[-1200:])
        print("STDOUT:", p.stdout[-1200:])
        raise RuntimeError(f"Failed on {base}, rc={p.returncode}")
    return json.loads(p.stdout.split("=== RR_JSON_START ===", 1)[1].strip().splitlines()[0])


def main():
    rr_rows = []
    for base, port in VMS:
        rr_rows.extend(run_vm(base, port))

    rr_path = OUT_DIR / "perf_k123_interleaved.csv"
    fieldnames = list(rr_rows[0].keys())
    with open(rr_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rr_rows)

    # Merge with K4..K7 from perf_raw_v5.csv into perf_raw_v6.csv
    v5_path = OUT_DIR / "perf_raw_v5.csv"
    with open(v5_path, encoding="utf-8") as fh:
        v5_rows = list(csv.DictReader(fh))

    kept = [r for r in v5_rows if r["config_id"] not in ("K1_NONE_8191", "K2_SIZE_8191", "K3_SHA_8191")]
    merged = kept + rr_rows

    cfg_order = ["K1_NONE_8191", "K2_SIZE_8191", "K3_SHA_8191", "K4_SHA_1024", "K5_SHA_128", "K6_SHA_128_OPT", "K7_SHA_128_Q64"]
    merged.sort(key=lambda r: (0 if r["os_name"] == "alt11" else 1, cfg_order.index(r["config_id"]), int(r["run_id"])))

    v6_path = OUT_DIR / "perf_ofat_raw.csv"
    with open(v6_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(merged)

    print("\n=== COUNTERBALANCED K1-K3 + K4-K7 SUMMARY (perf_raw_v6.csv) ===")
    for base, _ in VMS:
        print(f"\n--- {base.upper()} ---")
        for cid in cfg_order:
            sub = [r for r in merged if r["os_name"] == base and r["config_id"] == cid]
            vals = [float(r["avg_latency_us"]) for r in sub]
            m = statistics.mean(vals)
            sd = statistics.stdev(vals)
            med = statistics.median(vals)
            print(f"  {cid:14s}: n={len(sub):2d} {m:6.2f} +/- {sd:5.2f} (med={med:6.2f}) us | hit={sub[0]['cache_hit_ratio']} ev={sub[0]['obj_evictions']} col={sub[0]['obj_collisions']} qmax={sub[0]['max_queue_depth']} den={sub[0]['denied']}")

    print(f"\nSaved: {rr_path} and {v6_path}")


if __name__ == "__main__":
    main()
