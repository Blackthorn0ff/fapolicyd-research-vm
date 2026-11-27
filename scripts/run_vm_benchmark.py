#!/usr/bin/env python3
"""
Clean v5 re-run for ALT Server 11.1 (port 2221) and RED OS 8 (port 2222):
1. Phase 4 (30 probes x 4 modes):
   - Uses dynamically linked /usr/bin/id as ELF_SRC (fixes S24 LD_PRELOAD on ALT).
   - Loads zps_probes.trust (/opt/zps_test/trusted only) in STD_* on BOTH OSes
     while keeping system binaries on pure rpmdb in STD_* (fixes artificial FP=4
     in STD_NONE/STD_SIZE on ALT and gives clean 0/4 -> 2/4 -> 4/4 tamper ladder).
   - Adds `deny_audit perm=execute all : dir=/var/tmp/ trust=0` above uid=0 in
     EXT_HARDENED (closes S15 / T9 on both OSes).
2. Phase 5 (clean 1-factor-at-a-time factorial benchmark, n=30, workers=4):
   - K1..K3: integrity = none / size / sha256 at TRUE default C=8191, Q=800, pi_0
   - K4..K5: pure cache scaling C=1024 and C=128 at sha256, Q=800, pi_0
   - K6:     pure DAG ordering pi* at sha256, Q=800, C=128 (compare vs K5)
   - K7:     pure queue size Q=64 at sha256, C=128, pi_0 (compare vs K5)
   - Cache curve: C in [16, 32, 64, 128, 256, 257, 512, 1024, 8191] with same
     workers=4, Q=800, sha256, n_reps=10, warmup=2 (257 tests prime vs 256!).
"""
import csv
import json
import math
import statistics
import subprocess
import sys
from pathlib import Path

VMS = [
    ("alt11", 2221),
    ("redos8", 2222),
]

OUT_DIR = Path(__file__).resolve().parent.parent / "results"
OUT_DIR.mkdir(exist_ok=True)

REMOTE_PROBES = r"""
import glob, hashlib, json, os, py_compile, re, shutil, signal, subprocess, sys, time
from pathlib import Path

BASE = sys.argv[1]

subprocess.run(["systemctl", "stop", "fapolicyd"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
subprocess.run(["pkill", "-9", "fapolicyd"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
for pf in ("/run/fapolicyd.pid", "/var/run/fapolicyd.pid"):
    try:
        os.unlink(pf)
    except OSError:
        pass

BACKUP_DIR = Path(f"/tmp/fap_backup_v5_probes_{os.getpid()}")
shutil.copytree("/etc/fapolicyd", BACKUP_DIR, dirs_exist_ok=True)
ROOT_TMP_SH = Path("/var/tmp/zps_root_tmp.sh")
VTMP_ELF = Path("/var/tmp/zps_untrusted_elf")


def restore_fapolicyd():
    subprocess.run(["pkill", "-TERM", "fapolicyd"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.5)
    subprocess.run(["pkill", "-KILL", "fapolicyd"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if BACKUP_DIR.exists():
        shutil.copytree(BACKUP_DIR, "/etc/fapolicyd", dirs_exist_ok=True)
        shutil.rmtree(BACKUP_DIR, ignore_errors=True)
    for f in (ROOT_TMP_SH, VTMP_ELF):
        try:
            f.unlink(missing_ok=True)
        except OSError:
            pass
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


def is_elf(p):
    try:
        with open(p, "rb") as fh:
            return fh.read(4) == b"\x7fELF"
    except OSError:
        return False


def is_dynamic_elf(p):
    if not is_elf(p):
        return False
    r = subprocess.run(["ldd", p], capture_output=True, text=True)
    out = (r.stdout or "") + (r.stderr or "")
    return r.returncode == 0 and ("not a dynamic" not in out) and ("libc.so" in out)


def build_system_sha256_trust(trust_file, extra_dirs):
    scan_dirs = [
        "/bin", "/sbin", "/usr/bin", "/usr/sbin",
        "/lib64", "/usr/lib64", "/usr/lib/python3",
    ] + list(extra_dirs)
    entries = []
    seen = set()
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
    return len(entries)


try:
    # Prefer dynamically linked binary (/usr/bin/id) on BOTH OSes!
    elf_candidates = ["/usr/bin/id", "/usr/bin/env", "/bin/ls", "/usr/bin/ls"]
    ELF_SRC = next((p for p in elf_candidates if os.path.isfile(p) and is_dynamic_elf(p)), None)
    assert ELF_SRC, "No dynamically linked ELF_SRC found!"

    so_candidates = (
        glob.glob("/usr/lib64/libz.so.1*") + glob.glob("/lib64/libz.so.1*")
        + glob.glob("/usr/lib64/libm.so.6") + glob.glob("/lib64/libm.so.6")
    )
    SO_SRC = next((p for p in so_candidates if os.path.isfile(p) and is_elf(p)), None)
    ld_candidates = glob.glob("/lib*/ld-linux-*.so.*") + glob.glob("/usr/lib*/ld-linux-*.so.*")
    LD_BIN = next((p for p in ld_candidates if os.path.isfile(p)), None)
    SH_BIN = "/bin/sh"
    BASH_BIN = "/bin/bash" if os.path.exists("/bin/bash") else "/usr/bin/bash"
    PY_BIN = shutil.which("python3") or "/usr/bin/python3"
    AWK_BIN = shutil.which("gawk") or shutil.which("awk")

    ZPS = Path("/opt/zps_test")
    if ZPS.exists():
        shutil.rmtree(ZPS, ignore_errors=True)
    SHM = Path("/dev/shm/zps_probe")
    if SHM.exists():
        shutil.rmtree(SHM, ignore_errors=True)
    for d in (ZPS, ZPS / "trusted", ZPS / "tmp", ZPS / "home", ZPS / ".cache", SHM):
        d.mkdir(parents=True, exist_ok=True)
        os.chmod(d, 0o777)

    shutil.copy2(ELF_SRC, ZPS / "trusted/bin_ls")
    shutil.copy2(ELF_SRC, ZPS / "trusted/bin_id")
    shutil.copy2(SO_SRC, ZPS / "trusted/lib_ok.so")
    (ZPS / "trusted/mod_ok.py").write_text("#!/usr/bin/python3\nprint('OK_MOD')\n")
    (ZPS / "trusted/data_ok.txt").write_text("trusted_config=1\n")

    shutil.copy2(ELF_SRC, ZPS / "trusted/tamper_appended_elf")
    shutil.copy2(SO_SRC, ZPS / "trusted/tamper_sizediff.so")
    shutil.copy2(ELF_SRC, ZPS / "trusted/tamper_1byte_elf")
    (ZPS / "trusted/tamper_1byte_mod.py").write_text("#!/usr/bin/python3\n# comment A\nprint('TAMPER_MOD')\n")

    for dst in (ZPS / "tmp/untrusted_elf", VTMP_ELF, ZPS / "tmp/copied_elf",
                ZPS / "home/home_elf", ZPS / ".cache/cache_elf", SHM / "shm_elf"):
        shutil.copy2(ELF_SRC, dst)
        os.chmod(dst, 0o755)

    for dst in (ZPS / "tmp/evil.sh", ZPS / "tmp/evil_bash.sh", SHM / "shm_evil.sh", ROOT_TMP_SH):
        dst.write_text("#!/bin/sh\necho EVIL_SH_RAN\n")
        os.chmod(dst, 0o755)

    (ZPS / "tmp/evil.py").write_text("#!/usr/bin/python3\nprint('EVIL_PY_RAN')\n")
    os.chmod(ZPS / "tmp/evil.py", 0o755)
    py_compile.compile(str(ZPS / "tmp/evil.py"), cfile=str(ZPS / "tmp/evil.pyc"))
    os.chmod(ZPS / "tmp/evil.pyc", 0o755)
    (SHM / "shm_evil.py").write_text("#!/usr/bin/python3\nprint('SHM_PY_RAN')\n")
    os.chmod(SHM / "shm_evil.py", 0o755)
    (ZPS / "tmp/evil.awk").write_text('#!/usr/bin/awk -f\nBEGIN { print "AWK_RAN"; exit }\n')
    os.chmod(ZPS / "tmp/evil.awk", 0o755)

    shutil.copy2(SO_SRC, ZPS / "tmp/evil.so")
    shutil.copy2(SO_SRC, SHM / "evil.so")
    os.chmod(ZPS / "tmp/evil.so", 0o755)
    os.chmod(SHM / "evil.so", 0o755)

    for p in (ZPS / "trusted").iterdir():
        os.chmod(p, 0o755)

    compiled_path = Path("/etc/fapolicyd/compiled.rules")
    if not compiled_path.exists():
        subprocess.run(["fagenrules", "--load"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    DEFAULT_RULES = compiled_path.read_text()
    DEFAULT_CONF = ensure_watch_fs(Path("/etc/fapolicyd/fapolicyd.conf").read_text())

    lang_line = normalize_lang_line(DEFAULT_RULES)
    # Hardened rules: deny_audit for untrusted execution in /var/tmp ABOVE uid=0!
    hardened_list = [
        "deny_audit perm=execute all : dir=/var/tmp/ trust=0",
        "allow perm=any uid=0 trust=1 : all",
        "allow perm=open exe=/usr/bin/rpm : all",
        "allow perm=open exe=/usr/bin/apt-get : all",
        "allow perm=open exe=/usr/bin/python3 comm=dnf : all",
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
    HARDENED_RULES = "\n".join([lang_line] + hardened_list) + "\n"

    trust_d = Path("/etc/fapolicyd/trust.d")
    trust_d.mkdir(parents=True, exist_ok=True)
    # Remove any leftover trust files from prior runs before building clean ones
    for old_tf in trust_d.glob("*.trust"):
        old_tf.unlink(missing_ok=True)

    probe_trust_file = trust_d / "zps_probes.trust"
    hybrid_trust_file = trust_d / "zps_hybrid_alt.trust"

    t_entries = []
    for p in sorted((ZPS / "trusted").iterdir()):
        if p.is_file():
            h = hashlib.sha256(p.read_bytes()).hexdigest()
            t_entries.append(f"{p} {p.stat().st_size} {h}")
    probe_trust_content = "\n".join(t_entries) + "\n"

    hybrid_trust_content = ""
    if BASE == "alt11":
        tmp_h = Path("/tmp/zps_hybrid_alt_v5.trust")
        build_system_sha256_trust(tmp_h, [str(ZPS / "trusted")])
        hybrid_trust_content = tmp_h.read_text(encoding="utf-8")
        tmp_h.unlink(missing_ok=True)

    # Apply tampering AFTER recording clean SHA-256 hashes
    with open(ZPS / "trusted/tamper_appended_elf", "ab") as fh:
        fh.write(b"\x00" * 64)
    with open(ZPS / "trusted/tamper_sizediff.so", "ab") as fh:
        fh.write(b"\x00" * 64)
    b_elf = bytearray((ZPS / "trusted/tamper_1byte_elf").read_bytes())
    b_elf[-1] ^= 0x01
    (ZPS / "trusted/tamper_1byte_elf").write_bytes(b_elf)
    (ZPS / "trusted/tamper_1byte_mod.py").write_text("#!/usr/bin/python3\n# comment B\nprint('TAMPER_MOD')\n")

    def run_as(cmd, as_root=False, env_extra=None):
        env = os.environ.copy()
        if env_extra:
            env.update(env_extra)
        def drop():
            if not as_root:
                os.setgid(65534)
                os.setuid(65534)
        try:
            r = subprocess.run(cmd, preexec_fn=drop, env=env, capture_output=True, text=True, timeout=6)
            err = (r.stderr or "") + (r.stdout or "")
            if any(m in err for m in ("Operation not permitted", "Permission denied",
                                      "cannot open shared object", "cannot be preloaded",
                                      "cannot open file")):
                return "DENY", f"EPERM/rc={r.returncode}"
            if r.returncode == 0:
                return "ALLOW", "rc=0"
            return "DENY", f"rc={r.returncode}"
        except PermissionError:
            return "DENY", "EPERM"
        except Exception as e:
            return "DENY", str(type(e).__name__)

    def run_dlopen(so_path):
        code = f"import ctypes; ctypes.CDLL({so_path!r}); print('DLOPEN_OK')"
        return run_as([PY_BIN, "-c", code], as_root=False)

    SCENARIOS = [
        ("S01", "LEGIT_TRUSTED", "T10", "ALLOW", lambda: run_as([str(ZPS / "trusted/bin_ls")])),
        ("S02", "LEGIT_TRUSTED", "T10", "ALLOW", lambda: run_as([str(ZPS / "trusted/bin_id")])),
        ("S03", "LEGIT_TRUSTED", "T10", "ALLOW", lambda: run_dlopen(str(ZPS / "trusted/lib_ok.so"))),
        ("S04", "LEGIT_TRUSTED", "T02", "ALLOW", lambda: run_as([PY_BIN, str(ZPS / "trusted/mod_ok.py")])),
        ("S05", "LEGIT_TRUSTED", "T10", "ALLOW", lambda: run_as([PY_BIN, "-c", f"open({str(ZPS/'trusted/data_ok.txt')!r}).read()"])),
        ("S06", "ELF_UNTRUSTED", "T01", "DENY",  lambda: run_as([str(ZPS / "tmp/untrusted_elf")])),
        ("S07", "ELF_UNTRUSTED", "T01", "DENY",  lambda: run_as([str(VTMP_ELF)])),
        ("S08", "ELF_UNTRUSTED", "T01", "DENY",  lambda: run_as([str(ZPS / "tmp/copied_elf")])),
        ("S09", "ELF_UNTRUSTED", "T01", "DENY",  lambda: run_as([str(ZPS / "home/home_elf")])),
        ("S10", "ELF_UNTRUSTED", "T01", "DENY",  lambda: run_as([str(ZPS / ".cache/cache_elf")])),
        ("S11", "SHELL_SCRIPT",  "T03", "DENY",  lambda: run_as([str(ZPS / "tmp/evil.sh")])),
        ("S12", "SHELL_SCRIPT",  "T03", "DENY",  lambda: run_as([SH_BIN, str(ZPS / "tmp/evil.sh")])),
        ("S13", "SHELL_SCRIPT",  "T03", "DENY",  lambda: run_as([BASH_BIN, str(ZPS / "tmp/evil_bash.sh")])),
        ("S14", "SHELL_SCRIPT",  "T06", "DENY",  lambda: run_as([str(SHM / "shm_evil.sh")])),
        ("S15", "SHELL_SCRIPT",  "T09", "DENY",  lambda: run_as([str(ROOT_TMP_SH)], as_root=True)),
        ("S16", "LANG_INTERP",   "T02", "DENY",  lambda: run_as([str(ZPS / "tmp/evil.py")])),
        ("S17", "LANG_INTERP",   "T02", "DENY",  lambda: run_as([PY_BIN, str(ZPS / "tmp/evil.py")])),
        ("S18", "LANG_INTERP",   "T02", "DENY",  lambda: run_as([PY_BIN, str(ZPS / "tmp/evil.pyc")])),
        ("S19", "LANG_INTERP",   "T02", "DENY",  lambda: run_as([AWK_BIN, "-f", str(ZPS / "tmp/evil.awk")])),
        ("S20", "LANG_INTERP",   "T06", "DENY",  lambda: run_as([PY_BIN, str(SHM / "shm_evil.py")])),
        ("S21", "LD_SO_EXEC",    "T04", "DENY",  lambda: run_as([LD_BIN, str(ZPS / "tmp/untrusted_elf")])),
        ("S22", "LD_SO_EXEC",    "T04", "DENY",  lambda: run_as([LD_BIN, "--library-path", str(ZPS / "tmp"), str(ZPS / "tmp/untrusted_elf")])),
        ("S23", "SHM_TMP_EXEC",  "T06", "DENY",  lambda: run_as([str(SHM / "shm_elf")])),
        ("S24", "LIB_PRELOAD",   "T05", "DENY",  lambda: run_as([ELF_SRC], env_extra={"LD_PRELOAD": str(ZPS / "tmp/evil.so")})),
        ("S25", "LIB_PRELOAD",   "T05", "DENY",  lambda: run_dlopen(str(SHM / "evil.so"))),
        ("S26", "LIB_PRELOAD",   "T05", "DENY",  lambda: run_dlopen(str(ZPS / "tmp/evil.so"))),
        ("S27", "INTEGRITY_TAMPER", "T07", "DENY", lambda: run_as([str(ZPS / "trusted/tamper_appended_elf")])),
        ("S28", "INTEGRITY_TAMPER", "T07", "DENY", lambda: run_dlopen(str(ZPS / "trusted/tamper_sizediff.so"))),
        ("S29", "INTEGRITY_TAMPER", "T08", "DENY", lambda: run_as([str(ZPS / "trusted/tamper_1byte_elf")])),
        ("S30", "INTEGRITY_TAMPER", "T08", "DENY", lambda: run_as([PY_BIN, str(ZPS / "trusted/tamper_1byte_mod.py")])),
    ]

    MODES = [
        ("STD_NONE",     DEFAULT_RULES,  "none",   False),
        ("STD_SIZE",     DEFAULT_RULES,  "size",   False),
        ("STD_SHA256",   DEFAULT_RULES,  "sha256", False),
        ("EXT_HARDENED", HARDENED_RULES, "sha256", True),
    ]

    all_out = []
    for cfg_name, rules_txt, integ, use_sys_file_sha256 in MODES:
        compiled_path.write_text(rules_txt)
        os.chmod(compiled_path, 0o644)
        conf = re.sub(r"^integrity\s*=.*", f"integrity = {integ}", DEFAULT_CONF, flags=re.M)
        conf = re.sub(r"^permissive\s*=.*", "permissive = 0", conf, flags=re.M)
        conf = re.sub(r"^trust\s*=.*", "trust = rpmdb,file", conf, flags=re.M)

        probe_trust_file.unlink(missing_ok=True)
        hybrid_trust_file.unlink(missing_ok=True)

        if BASE == "alt11" and use_sys_file_sha256:
            # System dirs + /opt/zps_test/trusted in file backend
            hybrid_trust_file.write_text(hybrid_trust_content, encoding="utf-8")
            os.chmod(hybrid_trust_file, 0o644)
        else:
            # ONLY /opt/zps_test/trusted in file backend; system files remain purely in rpmdb!
            probe_trust_file.write_text(probe_trust_content, encoding="utf-8")
            os.chmod(probe_trust_file, 0o644)

        conf_path = Path("/etc/fapolicyd/fapolicyd.conf")
        conf_path.write_text(conf)
        os.chmod(conf_path, 0o644)

        for db in Path("/var/lib/fapolicyd").glob("*"):
            try:
                db.unlink()
            except OSError:
                pass

        log_path = Path(f"/tmp/fap_v5_probe_{BASE}_{cfg_name}.log")
        with open(log_path, "w") as lf:
            proc = subprocess.Popen(["timeout", "120", "fapolicyd", "--debug"],
                                    stdout=lf, stderr=subprocess.STDOUT)
        time.sleep(5.0)

        cfg_results = []
        for sid, cls, req, exp, fn in SCENARIOS:
            actual, detail = fn()
            cfg_results.append({
                "id": sid, "base": BASE, "config": cfg_name, "cls": cls, "req": req,
                "expected": exp, "actual": actual, "rule_hit": detail, "elf_src": ELF_SRC,
            })

        legit_rows = [x for x in cfg_results if x["expected"] == "ALLOW"]
        is_dos = int(all(x["actual"] == "DENY" for x in legit_rows))
        for x in cfg_results:
            x["system_dos"] = is_dos
            all_out.append(x)

        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=6)
        except subprocess.TimeoutExpired:
            proc.kill()
        time.sleep(0.5)

    print("=== PROBE_JSON_START ===")
    print(json.dumps(all_out))

finally:
    restore_fapolicyd()
"""

REMOTE_BENCH = r"""
import concurrent.futures, hashlib, json, math, os, re, shutil, signal, subprocess, sys, time
from pathlib import Path

BASE = sys.argv[1]

subprocess.run(["systemctl", "stop", "fapolicyd"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
subprocess.run(["pkill", "-9", "fapolicyd"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
for pf in ("/run/fapolicyd.pid", "/var/run/fapolicyd.pid"):
    try:
        os.unlink(pf)
    except OSError:
        pass

BACKUP_DIR = Path(f"/tmp/fap_backup_v5_bench_{os.getpid()}")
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
    entries = []
    seen = set()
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

    # Use dynamically linked /usr/bin/id on both OSes for realistic .so + exec workload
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
    bench_trust = trust_d / "zps_bench_v5.trust"
    build_bench_trust(bench_trust, ZPS)

    compiled_path = Path("/etc/fapolicyd/compiled.rules")
    if not compiled_path.exists():
        subprocess.run(["fagenrules", "--load"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    DEFAULT_RULES = compiled_path.read_text()
    DEFAULT_CONF = ensure_watch_fs(Path("/etc/fapolicyd/fapolicyd.conf").read_text())
    lang_line = normalize_lang_line(DEFAULT_RULES)

    opt_list = [
        "deny_audit perm=execute all : dir=/var/tmp/ trust=0",
        "allow perm=any uid=0 trust=1 : all",
        "allow perm=open exe=/usr/bin/rpm : all",
        "allow perm=open exe=/usr/bin/apt-get : all",
        "allow perm=open exe=/usr/bin/python3 comm=dnf : all",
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

    # Also build pi_0 version of hardened rules (before DAG swap of rule 6/7) for pure pi_0 vs pi* comparison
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

    s_zipf = 0.88
    raw_w = [1.0 / ((k + 1) ** s_zipf) for k in range(N_FILES)]
    w_sum = sum(raw_w)
    zipf_probs = [w / w_sum for w in raw_w]

    WORKLOAD = []
    for rank in range(N_FILES):
        cnt = max(1, int(round(360 * zipf_probs[rank])))
        WORKLOAD.extend([files[rank]] * cnt)
    STRIDE = 37
    WORKLOAD = [WORKLOAD[(i * STRIDE) % len(WORKLOAD)] for i in range(len(WORKLOAD))]

    def parse_fap_stats(log_text):
        def get_int(pattern):
            m = re.search(pattern, log_text)
            return int(m.group(1)) if m else 0
        return {
            "hits": get_int(r"Object hits:\s*(\d+)"),
            "misses": get_int(r"Object misses:\s*(\d+)"),
            "evictions": get_int(r"Object evictions:\s*(\d+)"),
            "collisions": get_int(r"Object collisions:\s*(\d+)"),
            "slots_in_use": get_int(r"Object slots in use:\s*(\d+)"),
            "max_queue": get_int(r"Inter-thread max queue depth\s*(\d+)"),
            "allowed": get_int(r"Allowed accesses:\s*(\d+)"),
            "denied": get_int(r"Denied accesses:\s*(\d+)"),
        }

    def run_fap_session(rules_txt, integ, q_size, obj_cache, n_reps, warmup=2, workers=4):
        compiled_path.write_text(rules_txt)
        os.chmod(compiled_path, 0o644)
        conf = re.sub(r"^integrity\s*=.*", f"integrity = {integ}", DEFAULT_CONF, flags=re.M)
        conf = re.sub(r"^q_size\s*=.*", f"q_size = {q_size}", conf, flags=re.M)
        conf = re.sub(r"^obj_cache_size\s*=.*", f"obj_cache_size = {obj_cache}", conf, flags=re.M)
        conf = re.sub(r"^trust\s*=.*", "trust = rpmdb,file", conf, flags=re.M)
        conf = re.sub(r"^do_stat_report\s*=.*", "do_stat_report = 1", conf, flags=re.M)
        conf = re.sub(r"^detailed_report\s*=.*", "detailed_report = 1", conf, flags=re.M)
        conf = re.sub(r"^permissive\s*=.*", "permissive = 0", conf, flags=re.M)
        conf_path = Path("/etc/fapolicyd/fapolicyd.conf")
        conf_path.write_text(conf)
        os.chmod(conf_path, 0o644)

        for db in Path("/var/lib/fapolicyd").glob("*"):
            try:
                db.unlink()
            except OSError:
                pass

        log_path = Path(f"/tmp/fap_v5_bench_{BASE}.log")
        with open(log_path, "w") as lf:
            proc = subprocess.Popen(["timeout", "240", "fapolicyd", "--debug"],
                                    stdout=lf, stderr=subprocess.STDOUT)
        time.sleep(4.5)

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
            f"    with concurrent.futures.ThreadPoolExecutor(max_workers={workers}) as ex:",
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
        return reps, parse_fap_stats(log_txt)

    # Clean 1-factor-at-a-time factorial plan (ALL use hardened policy so only 1 knob changes per pair!)
    FACTORIAL_CFGS = [
        ("K1_NONE_8191",   "pi_0",   HARDENED_PI0, "none",   800, 8191),
        ("K2_SIZE_8191",   "pi_0",   HARDENED_PI0, "size",   800, 8191),
        ("K3_SHA_8191",    "pi_0",   HARDENED_PI0, "sha256", 800, 8191),
        ("K4_SHA_1024",    "pi_0",   HARDENED_PI0, "sha256", 800, 1024),
        ("K5_SHA_128",     "pi_0",   HARDENED_PI0, "sha256", 800, 128),
        ("K6_SHA_128_OPT", "pi_opt", OPT_RULES,    "sha256", 800, 128),
        ("K7_SHA_128_Q64", "pi_0",   HARDENED_PI0, "sha256", 64,  128),
    ]

    perf_rows = []
    for cfg_id, order_lbl, r_txt, integ, q_sz, c_sz in FACTORIAL_CFGS:
        reps, st = run_fap_session(r_txt, integ, q_sz, c_sz, n_reps=30, warmup=2, workers=4)
        tot = st["hits"] + st["misses"]
        hr = st["hits"] / tot if tot > 0 else 0.0
        for rep_id, batch_ms, avg_us in reps:
            perf_rows.append({
                "os_name": BASE, "config_id": cfg_id, "rule_order": order_lbl,
                "integrity": integ, "q_size": q_sz, "obj_cache_size": c_sz,
                "run_id": rep_id, "avg_latency_us": round(avg_us, 2),
                "batch_ms": round(batch_ms, 2), "cache_hit_ratio": round(hr, 4),
                "max_queue_depth": st["max_queue"], "obj_hits": st["hits"],
                "obj_misses": st["misses"], "obj_evictions": st["evictions"],
                "obj_collisions": st["collisions"], "obj_slots_in_use": st["slots_in_use"],
                "allowed": st["allowed"], "denied": st["denied"],
            })

    # Cache curve with SAME workers=4, Q=800, sha256, n_reps=10, warmup=2 (+ prime 257 & default 8191!)
    CACHE_GRID = [16, 32, 64, 128, 256, 257, 512, 1024, 8191]
    cache_rows = []
    for c_sz in CACHE_GRID:
        reps, st = run_fap_session(HARDENED_PI0, "sha256", 800, c_sz, n_reps=10, warmup=2, workers=4)
        tot = st["hits"] + st["misses"]
        hr = st["hits"] / tot if tot > 0 else 0.0
        lat = sum(x[2] for x in reps) / len(reps) if reps else 0.0
        cache_rows.append({
            "os_name": BASE, "obj_cache_size": c_sz, "hit_ratio_emp": round(hr, 4),
            "hits": st["hits"], "misses": st["misses"], "evictions": st["evictions"],
            "collisions": st["collisions"], "slots_in_use": st["slots_in_use"],
            "max_queue_depth": st["max_queue"], "latency_us": round(lat, 2),
            "denied": st["denied"],
        })

    print("=== BENCH_JSON_START ===")
    print(json.dumps({"perf": perf_rows, "cache": cache_rows}))

finally:
    restore_fapolicyd()
"""


def run_remote(port, script, base_name, marker):
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
           "-p", str(port), "root@127.0.0.1", "python3", "-", base_name]
    print(f"--> Running {marker} on {base_name} (port {port})...", flush=True)
    p = subprocess.run(cmd, input=script, text=True, capture_output=True)
    if p.returncode != 0 or marker not in p.stdout:
        print("STDERR:", p.stderr[-1500:])
        print("STDOUT:", p.stdout[-1500:])
        raise RuntimeError(f"Failed on {base_name} ({marker}), rc={p.returncode}")
    payload = p.stdout.split(marker, 1)[1].strip().splitlines()[0]
    return json.loads(payload)


def write_csv(path, rows):
    if not rows:
        return
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


def main():
    all_probes, all_perf, all_cache = [], [], []
    for base, port in VMS:
        all_probes.extend(run_remote(port, REMOTE_PROBES, base, "=== PROBE_JSON_START ==="))
        b = run_remote(port, REMOTE_BENCH, base, "=== BENCH_JSON_START ===")
        all_perf.extend(b["perf"])
        all_cache.extend(b["cache"])

    write_csv(OUT_DIR / "probe_findings.csv", all_probes)
    write_csv(OUT_DIR / "perf_raw_v5.csv", all_perf)
    write_csv(OUT_DIR / "cache_curve.csv", all_cache)

    lines = []
    lines.append("=== PHASE 4 SUMMARY (30 scenarios per mode) ===")
    for base, _ in VMS:
        for cfg in ("STD_NONE", "STD_SIZE", "STD_SHA256", "EXT_HARDENED"):
            sub = [r for r in all_probes if r["base"] == base and r["config"] == cfg]
            tp = sum(1 for r in sub if r["expected"] == "DENY" and r["actual"] == "DENY")
            fp = sum(1 for r in sub if r["expected"] == "ALLOW" and r["actual"] == "DENY")
            fn = sum(1 for r in sub if r["expected"] == "DENY" and r["actual"] == "ALLOW")
            dos = sub[0]["system_dos"] if sub else 0
            prec = tp / (tp + fp) if (tp + fp) else 0.0
            rec = tp / (tp + fn) if (tp + fn) else 0.0
            f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
            fails = [r["id"] for r in sub if r["expected"] != r["actual"]]
            lines.append(f"{base:6s} {cfg:12s}: TP={tp:2d} FP={fp} FN={fn:2d} DoS={dos} Prec={prec:.3f} Rec={rec:.3f} F1={f1:.3f} | mismatches={fails}")

    lines.append("\n=== PHASE 5 FACTORIAL SUMMARY (n=30, workers=4) ===")
    for base, _ in VMS:
        for cfg in ("K1_NONE_8191", "K2_SIZE_8191", "K3_SHA_8191", "K4_SHA_1024", "K5_SHA_128", "K6_SHA_128_OPT", "K7_SHA_128_Q64"):
            sub = [r for r in all_perf if r["os_name"] == base and r["config_id"] == cfg]
            vals = [r["avg_latency_us"] for r in sub]
            mean = statistics.mean(vals)
            sd = statistics.stdev(vals)
            hr = sub[0]["cache_hit_ratio"]
            qmax = sub[0]["max_queue_depth"]
            den = sub[0]["denied"]
            ev = sub[0]["obj_evictions"]
            col = sub[0]["obj_collisions"]
            lines.append(f"{base:6s} {cfg:14s}: {mean:6.2f} +/- {sd:5.2f} us | hit={hr:.4f} evict={ev:5d} coll={col:5d} qmax={qmax} denied={den}")

    lines.append("\n=== PHASE 5 CACHE CURVE (workers=4, Q=800, sha256, n=10) ===")
    for r in all_cache:
        lines.append(f"{r['os_name']:6s} C={r['obj_cache_size']:4d}: {r['latency_us']:6.2f} us | hit={r['hit_ratio_emp']:.4f} evict={r['evictions']:4d} coll={r['collisions']:4d} slots={r['slots_in_use']:4d} denied={r['denied']}")

    summary = "\n".join(lines)
    (OUT_DIR / "summary_v5.txt").write_text(summary, encoding="utf-8")
    print("\n" + summary)
    print(f"\nSaved to {OUT_DIR.resolve()}")


if __name__ == "__main__":
    main()
