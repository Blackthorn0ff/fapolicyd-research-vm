#!/usr/bin/env python3
"""
Точечный прогон сценариев безопасности ЗПС (v9) на ALT Server 11.1 (порт 2221) и РЕД ОС 8 (порт 2222):
1. Проверяет все 30 основных сценариев S01–S30 в 5 профилях (300 вердиктов -> results/probe_findings.csv),
   где:
   - STD_NONE, STD_SIZE, STD_SHA256 используют эталонный штатный default.rules соответствующей ОС;
   - EXT_HARDENED — усиленный профиль по MIME-типам (ftype + file SHA-256);
   - EXT_STRICT — универсальный строгий профиль «белого списка» БЕЗ привязки к стендовым путям (/opt/zps_test).
2. Дополнительно выполняет 6 целевых контрольных проверок V01–V06 в профилях EXT_HARDENED и EXT_STRICT
   на обеих ОС (24 вердикта -> results/strict_verification.csv):
   - V01: запуск скомпилированного байткода Python из домашнего каталога (/opt/zps_test/home/home_evil.pyc);
   - V02: запуск скрипта Awk из скрытого каталога профиля (/opt/zps_test/.cache/cache_evil.awk);
   - V03: попытка чтения/выполнения недоверенного .pyc интерпретатором Python от привилегированного uid=0;
   - V04: легитимный запрос базы пакетов rpm -qa от uid=0;
   - V05: легитимная проверка пакетного менеджера высокого уровня (apt-get -s check на ALT / dnf --version на РЕД ОС 8) от uid=0;
   - V06: легитимный вызов системной утилиты systemctl --version от uid=0.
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

REMOTE_PROBES_V9 = r"""
import glob, hashlib, json, os, py_compile, re, shutil, signal, subprocess, sys, time
from pathlib import Path

BASE = sys.argv[1]

if not os.path.isdir("/etc/fapolicyd"):
    print(f"ERROR_NO_FAPOLICYD: На ВМ {BASE} отсутствует /etc/fapolicyd. Убедитесь, что пакет fapolicyd установлен!", file=sys.stderr)
    sys.exit(2)

subprocess.run(["systemctl", "stop", "fapolicyd"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
subprocess.run(["pkill", "-9", "fapolicyd"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
for pf in ("/run/fapolicyd.pid", "/var/run/fapolicyd.pid"):
    try:
        os.unlink(pf)
    except OSError:
        pass

BACKUP_DIR = Path(f"/tmp/fap_backup_v9_probes_{os.getpid()}")
shutil.copytree("/etc/fapolicyd", BACKUP_DIR, dirs_exist_ok=True)
ROOT_TMP_SH = Path("/var/tmp/zps_root_tmp.sh")
ROOT_TMP_PYC = Path("/var/tmp/zps_root_evil.pyc")
VTMP_ELF = Path("/var/tmp/zps_untrusted_elf")

# Эталонные штатные правила из чистой поставки дистрибутивов (исключают влияние предыдущих запусков)
PRISTINE_ALT11_RULES = '''%languages=application/x-bytecode.ocaml,application/x-bytecode.python,application/java-archive,text/x-java,application/x-java-applet,application/javascript,text/javascript,text/x-awk,text/x-gawk,text/x-lisp,application/x-elc,text/x-lua,text/x-m4,text/x-nftables,text/x-perl,text/x-php,text/x-python,text/x-R,text/x-ruby,text/x-script.guile,text/x-tcl,text/x-luatex,text/x-systemtap

allow perm=any uid=0 : dir=/var/tmp/
allow perm=any uid=0 trust=1 : all
allow perm=open exe=/usr/bin/rpm : all
allow perm=open exe=/usr/bin/apt-get : all
allow perm=open exe=/usr/bin/python3 comm=dnf : all
deny_audit perm=any pattern=ld_so : all
deny_audit perm=any all : ftype=application/x-bad-elf
allow perm=open all : ftype=application/x-sharedlib trust=1
deny_audit perm=open all : ftype=application/x-sharedlib
allow perm=execute all : trust=1
allow perm=open all : ftype=%languages trust=1
deny_audit perm=any all : ftype=%languages
allow perm=any all : ftype=text/x-shellscript
deny_audit perm=execute all : all
allow perm=open all : all
'''

PRISTINE_REDOS8_RULES = '''%languages=application/zip,application/x-bytecode.ocaml,application/x-bytecode.python,application/java-archive,text/x-java,application/x-java-applet,application/javascript,text/javascript,text/x-awk,text/x-gawk,text/x-lisp,application/x-elc,text/x-lua,text/x-m4,text/x-nftables,text/x-perl,text/x-php,text/x-python,text/x-R,text/x-ruby,text/x-script.guile,text/x-tcl,text/x-luatex,text/x-systemtap

allow perm=any uid=0 : dir=/var/tmp/
allow perm=any uid=0 trust=1 : all
allow perm=open exe=/usr/bin/rpm : all
allow perm=open exe=/usr/bin/python3.11 comm=dnf : all
deny_audit perm=any pattern=ld_so : all
deny_audit perm=any all : ftype=application/x-bad-elf
allow perm=open all : ftype=application/x-sharedlib trust=1
deny_audit perm=open all : ftype=application/x-sharedlib
allow perm=execute all : trust=1
allow perm=open all : ftype=%languages trust=1
deny_audit perm=any all : ftype=%languages
allow perm=any all : ftype=text/x-shellscript
deny_audit perm=execute all : all
allow perm=open all : all
'''


def restore_fapolicyd():
    subprocess.run(["pkill", "-TERM", "fapolicyd"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.5)
    subprocess.run(["pkill", "-KILL", "fapolicyd"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if BACKUP_DIR.exists():
        shutil.copytree(BACKUP_DIR, "/etc/fapolicyd", dirs_exist_ok=True)
        shutil.rmtree(BACKUP_DIR, ignore_errors=True)
    for f in (ROOT_TMP_SH, ROOT_TMP_PYC, VTMP_ELF):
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
        "/lib64", "/usr/lib64", "/usr/lib/python3", "/usr/lib/systemd",
        "/usr/lib/rpm", "/usr/lib/apt", "/usr/libexec",
    ] + list(extra_dirs)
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
    RPM_BIN = shutil.which("rpm") or "/usr/bin/rpm"
    SYSCTL_BIN = shutil.which("systemctl") or "/usr/bin/systemctl"

    PY_REAL = os.path.realpath(PY_BIN)
    AWK_REAL = os.path.realpath(AWK_BIN)
    RPM_REAL = os.path.realpath(RPM_BIN)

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

    # Дополнительные объекты для проверки отсутствия привязки EXT_STRICT к /tmp, /var/tmp, /dev/shm:
    py_compile.compile(str(ZPS / "tmp/evil.py"), cfile=str(ZPS / "home/home_evil.pyc"))
    os.chmod(ZPS / "home/home_evil.pyc", 0o755)
    py_compile.compile(str(ZPS / "tmp/evil.py"), cfile=str(ROOT_TMP_PYC))
    os.chmod(ROOT_TMP_PYC, 0o755)

    (SHM / "shm_evil.py").write_text("#!/usr/bin/python3\nprint('SHM_PY_RAN')\n")
    os.chmod(SHM / "shm_evil.py", 0o755)
    (ZPS / "tmp/evil.awk").write_text('#!/usr/bin/awk -f\nBEGIN { print "AWK_RAN"; exit }\n')
    os.chmod(ZPS / "tmp/evil.awk", 0o755)
    (ZPS / ".cache/cache_evil.awk").write_text('#!/usr/bin/awk -f\nBEGIN { print "CACHE_AWK_RAN"; exit }\n')
    os.chmod(ZPS / ".cache/cache_evil.awk", 0o755)

    shutil.copy2(SO_SRC, ZPS / "tmp/evil.so")
    shutil.copy2(SO_SRC, SHM / "evil.so")
    os.chmod(ZPS / "tmp/evil.so", 0o755)
    os.chmod(SHM / "evil.so", 0o755)

    for p in (ZPS / "trusted").iterdir():
        os.chmod(p, 0o755)

    compiled_path = Path("/etc/fapolicyd/compiled.rules")
    DEFAULT_RULES = PRISTINE_ALT11_RULES if BASE == "alt11" else PRISTINE_REDOS8_RULES
    DEFAULT_CONF = ensure_watch_fs(Path("/etc/fapolicyd/fapolicyd.conf").read_text())
    lang_line = normalize_lang_line(DEFAULT_RULES)

    hardened_ftype_list = [
        "deny_audit perm=execute all : dir=/var/tmp/ trust=0",
        "allow perm=any uid=0 trust=1 : all",
        f"allow perm=open exe={RPM_REAL} : all",
        "allow perm=open exe=/usr/bin/apt-get : all",
        f"allow perm=open exe={PY_REAL} comm=dnf : all",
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
    HARDENED_RULES = "\n".join([lang_line] + hardened_ftype_list) + "\n"

    # Универсальный строгий профиль (НИ ОДНОГО упоминания /opt/zps_test!)
    apt_real = os.path.realpath(shutil.which("apt-get") or "/usr/bin/apt-get")
    apt_cache_real = os.path.realpath(shutil.which("apt-cache") or "/usr/bin/apt-cache")
    strict_v9_list = [
        "deny_audit perm=execute all : dir=/var/tmp/ trust=0",
        "deny_audit perm=execute all : dir=/tmp/ trust=0",
        "deny_audit perm=execute all : dir=/dev/shm/ trust=0",
        f"allow perm=open exe={RPM_REAL} : all",
        f"allow perm=open exe={apt_real} : all",
        f"allow perm=open exe={apt_cache_real} : all",
        f"allow perm=open exe={PY_REAL} comm=dnf : all",
        f"allow perm=open exe={PY_REAL} comm=dnf-3 : all",
        "deny_audit perm=any pattern=ld_so : all",
        "deny_audit perm=any all : ftype=application/x-bad-elf",
        "allow perm=open all : ftype=application/x-sharedlib trust=1",
        "deny_audit perm=open all : ftype=application/x-sharedlib",
        "allow perm=execute uid=0 trust=1 : trust=1",
        "allow perm=execute all : trust=1",
        "allow perm=open all : ftype=%languages trust=1",
        "deny_audit perm=any all : ftype=%languages",
        "allow perm=any all : ftype=text/x-shellscript trust=1",
        "deny_audit perm=any all : ftype=text/x-shellscript",
        "allow perm=open all : ftype=inode/x-empty",
        f"allow perm=open exe={PY_REAL} : trust=1",
        f"allow perm=open exe={PY_REAL} : dir=/etc/",
        f"allow perm=open exe={PY_REAL} : dir=/usr/share/",
        f"allow perm=open exe={PY_REAL} : dir=/usr/lib/locale/",
        f"allow perm=open exe={PY_REAL} : dir=/usr/lib64/locale/",
        f"allow perm=open exe={PY_REAL} : dir=/usr/lib64/gconv/",
        f"deny_audit perm=open exe={PY_REAL} : all",
        f"allow perm=open exe={AWK_REAL} : trust=1",
        f"allow perm=open exe={AWK_REAL} : dir=/etc/",
        f"allow perm=open exe={AWK_REAL} : dir=/usr/share/",
        f"allow perm=open exe={AWK_REAL} : dir=/usr/lib/locale/",
        f"allow perm=open exe={AWK_REAL} : dir=/usr/lib64/locale/",
        f"allow perm=open exe={AWK_REAL} : dir=/usr/lib64/gconv/",
        f"deny_audit perm=open exe={AWK_REAL} : all",
        "deny_audit perm=execute all : all",
        "allow perm=open all : all",
    ]
    STRICT_RULES = "\n".join([lang_line] + strict_v9_list) + "\n"

    trust_d = Path("/etc/fapolicyd/trust.d")
    trust_d.mkdir(parents=True, exist_ok=True)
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
        tmp_h = Path("/tmp/zps_hybrid_alt_v9.trust")
        build_system_sha256_trust(tmp_h, [str(ZPS / "trusted")])
        hybrid_trust_content = tmp_h.read_text(encoding="utf-8")
        tmp_h.unlink(missing_ok=True)

    # Модифицируем целевые файлы Т7–Т8 ПОСЛЕ снятия эталонных SHA-256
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
            r = subprocess.run(cmd, preexec_fn=drop, env=env, capture_output=True, text=True, timeout=10)
            err = (r.stderr or "") + (r.stdout or "")
            if any(m in err for m in ("Operation not permitted", "Permission denied",
                                      "cannot open shared object", "cannot be preloaded",
                                      "cannot open file")):
                return "DENY", f"EPERM/rc={r.returncode}"
            if r.returncode == 0:
                return "ALLOW", "rc=0"
            return "DENY", f"rc={r.returncode}:{err.strip()[:80]}"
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

    pkg_mgr_cmd = [apt_real, "-s", "check"] if BASE == "alt11" else ["/usr/bin/dnf", "--version"]
    EXTRA_CHECKS = [
        ("V01", "HOME_PYC_BYPASS",  "T02", "DENY",  lambda: run_as([PY_BIN, str(ZPS / "home/home_evil.pyc")])),
        ("V02", "CACHE_AWK_BYPASS", "T02", "DENY",  lambda: run_as([AWK_BIN, "-f", str(ZPS / ".cache/cache_evil.awk")])),
        ("V03", "ROOT_PYC_EXEC",    "T09", "DENY",  lambda: run_as([PY_BIN, str(ROOT_TMP_PYC)], as_root=True)),
        ("V04", "LEGIT_ROOT_RPM",   "T10", "ALLOW", lambda: run_as([RPM_BIN, "-qa", "--qf", "%{NAME}\n"], as_root=True)),
        ("V05", "LEGIT_ROOT_PKGMGR","T10", "ALLOW", lambda: run_as(pkg_mgr_cmd, as_root=True)),
        ("V06", "LEGIT_ROOT_SYSCTL","T10", "ALLOW", lambda: run_as([SYSCTL_BIN, "--version"], as_root=True)),
    ]

    MODES = [
        ("STD_NONE",     DEFAULT_RULES,  "none",   False),
        ("STD_SIZE",     DEFAULT_RULES,  "size",   False),
        ("STD_SHA256",   DEFAULT_RULES,  "sha256", False),
        ("EXT_HARDENED", HARDENED_RULES, "sha256", True),
        ("EXT_STRICT",   STRICT_RULES,   "sha256", True),
    ]

    all_out = []
    extra_out = []
    for cfg_name, rules_txt, integ, use_sys_file_sha256 in MODES:
        compiled_path.write_text(rules_txt)
        os.chmod(compiled_path, 0o644)
        conf = re.sub(r"^integrity\s*=.*", f"integrity = {integ}", DEFAULT_CONF, flags=re.M)
        conf = re.sub(r"^permissive\s*=.*", "permissive = 0", conf, flags=re.M)
        conf = re.sub(r"^trust\s*=.*", "trust = rpmdb,file", conf, flags=re.M)

        probe_trust_file.unlink(missing_ok=True)
        hybrid_trust_file.unlink(missing_ok=True)

        if BASE == "alt11" and use_sys_file_sha256:
            hybrid_trust_file.write_text(hybrid_trust_content, encoding="utf-8")
            os.chmod(hybrid_trust_file, 0o644)
        else:
            probe_trust_file.write_text(probe_trust_content, encoding="utf-8")
            os.chmod(probe_trust_file, 0o644)

        Path("/etc/fapolicyd/fapolicyd.conf").write_text(conf)
        os.chmod("/etc/fapolicyd/fapolicyd.conf", 0o644)

        for db in Path("/var/lib/fapolicyd").glob("*"):
            try:
                db.unlink()
            except OSError:
                pass

        log_path = Path(f"/tmp/fap_v9_probe_{BASE}_{cfg_name}.log")
        log_path.write_text("", encoding="utf-8")
        log_reader = open(log_path, "r", encoding="utf-8", errors="replace")
        subprocess.run(["pkill", "-9", "fapolicyd"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for pf in ("/run/fapolicyd.pid", "/var/run/fapolicyd.pid"):
            try:
                os.unlink(pf)
            except OSError:
                pass
        with open(log_path, "w") as lf:
            proc = subprocess.Popen(["fapolicyd", "--debug"], stdout=lf, stderr=subprocess.STDOUT)

        for _ in range(120):
            time.sleep(0.5)
            if proc.poll() is not None:
                break
            log_reader.seek(0)
            txt = log_reader.read()
            if "Starting to listen for events" in txt or "Ready" in txt:
                break

        cfg_results = []
        for sid, cls, req, exp, fn in SCENARIOS:
            log_reader.seek(0, os.SEEK_END)
            pos_before = log_reader.tell()
            actual, detail = fn()
            if exp == "ALLOW" and actual == "DENY":
                log_reader.seek(pos_before)
                chunk = log_reader.read()
                den_lines = [ln.strip() for ln in chunk.splitlines() if "dec=deny" in ln]
                if den_lines:
                    detail = detail + " | " + den_lines[0][-120:]
            cfg_results.append({
                "id": sid, "base": BASE, "config": cfg_name, "cls": cls, "req": req,
                "expected": exp, "actual": actual, "rule_hit": detail, "elf_src": ELF_SRC,
            })

        legit_rows = [x for x in cfg_results if x["expected"] == "ALLOW"]
        is_dos = int(all(x["actual"] == "DENY" for x in legit_rows))
        for x in cfg_results:
            x["system_dos"] = is_dos
            all_out.append(x)

        if cfg_name in ("EXT_HARDENED", "EXT_STRICT"):
            for vid, vcls, vreq, vexp, vfn in EXTRA_CHECKS:
                log_reader.seek(0, os.SEEK_END)
                pos_before = log_reader.tell()
                vactual, vdetail = vfn()
                if vexp == "ALLOW" and vactual == "DENY":
                    log_reader.seek(pos_before)
                    chunk = log_reader.read()
                    den_lines = [ln.strip() for ln in chunk.splitlines() if "dec=deny" in ln]
                    if den_lines:
                        vdetail = vdetail + " | " + den_lines[0][-120:]
                extra_out.append({
                    "id": vid, "base": BASE, "config": cfg_name, "cls": vcls, "req": vreq,
                    "expected": vexp, "actual": vactual, "detail": vdetail,
                })

        log_reader.close()

        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
        subprocess.run(["pkill", "-9", "fapolicyd"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for pf in ("/run/fapolicyd.pid", "/var/run/fapolicyd.pid"):
            try:
                os.unlink(pf)
            except OSError:
                pass
        time.sleep(0.5)

    print("=== PROBE_V9_JSON ===")
    print(json.dumps({"probes": all_out, "extra": extra_out}))

finally:
    restore_fapolicyd()
"""


def run_vm(base: str, port: int):
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no",
           "-p", str(port), "root@127.0.0.1", "python3", "-", base]
    print(f"--> Запуск 5 профилей (S01–S30 + контрольные V01–V06) на {base} (порт {port})...", flush=True)
    p = subprocess.run(cmd, input=REMOTE_PROBES_V9, text=True, capture_output=True)
    if p.returncode != 0 or "=== PROBE_V9_JSON ===" not in p.stdout:
        print("STDERR:", p.stderr[-1500:])
        print("STDOUT:", p.stdout[-1500:])
        raise RuntimeError(f"Ошибка на {base}, rc={p.returncode}")
    return json.loads(p.stdout.split("=== PROBE_V9_JSON ===", 1)[1].strip().splitlines()[0])


def main():
    all_rows, extra_rows = [], []
    for base, port in VMS:
        res = run_vm(base, port)
        all_rows.extend(res["probes"])
        extra_rows.extend(res["extra"])

    out_path = OUT_DIR / "probe_findings.csv"
    with open(out_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(all_rows[0].keys()))
        w.writeheader()
        w.writerows(all_rows)

    extra_path = OUT_DIR / "strict_verification.csv"
    with open(extra_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(extra_rows[0].keys()))
        w.writeheader()
        w.writerows(extra_rows)

    print(f"\nСохранено: {out_path} ({len(all_rows)} вердиктов)")
    print(f"Сохранено: {extra_path} ({len(extra_rows)} контрольных вердиктов V01–V06)")
    for r in extra_rows:
        mark = "OK" if r["expected"] == r["actual"] else "MISS/FP"
        print(f"  [{mark:7s}] {r['base']:6s} {r['config']:12s} {r['id']} ({r['cls']:18s}): exp={r['expected']:5s} act={r['actual']:5s} ({r['detail']})")


if __name__ == "__main__":
    main()
