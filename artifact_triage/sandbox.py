"""One read-only input per worker. The web process does not parse sample formats."""
import ctypes
import ctypes.util
import errno
import os
from pathlib import Path
import resource
import shutil
import signal
import subprocess
import tempfile
import time

from .jsonsafe import loads
from .evidence_contract import valid_fact

ROOT = Path(__file__).resolve().parent
KIT = Path("/opt/atw-tools")  # Dedicated, operator-managed read-only tool installation.
STAGES = ("identify", "structure", "strings", "yara", "capa", "floss", "die", "disasm", "ghidra")
LIMITS = {"identify": 10, "structure": 22, "strings": 22, "yara": 35, "capa": 115,
          "floss": 100, "die": 35, "disasm": 30, "ghidra": 210, "doctor": 10}
OUTPUT_LIMIT = 3 * 1024 * 1024
FACT_TYPES = {
    "identify": {"zip_summary","zip_mask","zip_path","zip_active","format","format_description","entropy","packing_hint"},
    "structure": {"source_help","source_token","pdf_link","pdf_excerpt","pdf_pages","pe_version","pe_type","elf_type","elf_library","source_statement","source_coverage","office_document","document_text","document_link","vba_link","vba_module","architecture","entry","signature","section","packing_hint","wx_section","entry_in_wx","import_library","import","export","symbol"},
    "strings": {"usage_text"} | {"artifact:"+s for s in ("url","domain","ip","hash","registry","path","filename","process_name")},
    "yara": {"yara_match"}, "floss": {"floss_string"}, "capa": {"capability","attack"},
    "die": {"die_detection","packing_hint"}, "disasm": {"assembly_function"},
    "ghidra": {"decompiled_function"}, "doctor": set(),
}
# Deny socket creation on every allowed native invocation; libseccomp kills an
# unexpected syscall architecture. No inherited network FDs enter the worker.
BLOCK = ("socket", "socketpair", "connect", "bind", "listen", "accept", "accept4",
         "sendto", "sendmsg", "sendmmsg", "recvfrom", "recvmsg", "recvmmsg",
         "io_uring_setup", "io_uring_enter", "io_uring_register", "bpf", "ptrace",
         "process_vm_readv", "process_vm_writev", "pidfd_getfd", "open_by_handle_at",
         "mount", "umount2", "fsopen", "fsmount", "move_mount", "open_tree",
         "mount_setattr", "pivot_root", "unshare", "setns", "userfaultfd",
         "perf_event_open", "keyctl", "add_key", "request_key", "memfd_create")


def write_filter(file):
    lib = ctypes.CDLL(ctypes.util.find_library("seccomp") or "libseccomp.so.2")
    ptr, integer, uint = ctypes.c_void_p, ctypes.c_int, ctypes.c_uint32
    lib.seccomp_init.argtypes, lib.seccomp_init.restype = [uint], ptr
    lib.seccomp_release.argtypes = [ptr]
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_rule_add.argtypes = [ptr, uint, integer, ctypes.c_uint]
    lib.seccomp_export_bpf.argtypes = [ptr, integer]
    ctx = lib.seccomp_init(0x7FFF0000)  # SCMP_ACT_ALLOW
    if not ctx:
        raise OSError("libseccomp init")
    try:
        for name in BLOCK:
            nr = lib.seccomp_syscall_resolve_name(name.encode("ascii"))
            if nr >= 0 and lib.seccomp_rule_add(ctx, 0x00050000 | errno.EPERM, nr, 0):
                raise OSError("seccomp rule " + name)
        if lib.seccomp_export_bpf(ctx, file.fileno()):
            raise OSError("seccomp export")
        file.seek(0)
    finally:
        lib.seccomp_release(ctx)


def isolation_profile():
    profile = os.getenv("ATW_ISOLATION_PROFILE","netns")
    if profile not in ("netns", "seccomp"):
        raise ValueError("ATW_ISOLATION_PROFILE must be netns or seccomp")
    return profile


def argv(stage, sample, filter_fd, powershell=False):
    if stage not in LIMITS:
        raise ValueError("Unknown analyzer")
    bubble = shutil.which("bwrap")
    if not bubble or os.getuid() == 0:
        raise RuntimeError("bubblewrap and a non-root Linux account are required.")
    args = [bubble, "--unshare-user", "--unshare-pid", "--unshare-ipc", "--unshare-uts",
            "--disable-userns",
            "--die-with-parent", "--new-session", "--cap-drop", "ALL", "--clearenv",
            "--ro-bind", "/usr", "/usr"]
    profile = isolation_profile()
    if profile == "netns":
        args += ["--unshare-net"]
    for path in ("/lib", "/lib64", "/bin", "/sbin", "/etc/ld.so.cache", "/etc/alternatives",
                 "/etc/localtime", *sorted(str(p) for p in Path("/etc").glob("java-*-openjdk"))):
        if Path(path).exists():
            args += ["--ro-bind", path, path]
    if KIT.is_dir():
        args += ["--ro-bind", str(KIT), str(KIT)]
    args += ["--proc", "/proc", "--dev", "/dev", "--size", str((384 if stage == "ghidra" else 96) << 20),
             "--tmpfs", "/tmp", "--dir", "/input", "--dir", "/app",
             "--ro-bind", str(ROOT / "worker"), "/app", "--ro-bind", str(sample), "/input/sample",
             "--remount-ro", "/", "--chdir", "/tmp", "--setenv", "HOME", "/tmp",
             "--setenv", "PATH", "/opt/atw-tools/bin:/usr/bin:/bin",
             "--setenv", "ATW_ISOLATION_PROFILE", profile,
             "--setenv", "LANG", "C.UTF-8", "--setenv", "LC_ALL", "C.UTF-8",
             "--setenv", "TMPDIR", "/tmp", "--setenv", "XDG_CACHE_HOME", "/tmp/cache",
             "--setenv", "XDG_CONFIG_HOME", "/tmp/config",
             "--setenv", "JAVA_TOOL_OPTIONS", "-XX:ActiveProcessorCount=2 -XX:+UseSerialGC -XX:-UsePerfData",
             "--seccomp", str(filter_fd), "--"]
    python = "/opt/atw-tools/venv/bin/python" if (KIT / "venv/bin/python").is_file() else "/usr/bin/python3"
    # Apply the limits *inside* bwrap, before the trusted worker opens the input.
    mem = {"ghidra": 8192, "floss": 2048, "capa": 2048}.get(stage, 768) << 20
    open_files = 128
    if stage == "ghidra":
        # The headless JVM keeps many files open while loading its modules.
        hard_limit = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
        open_files = 4096 if hard_limit == resource.RLIM_INFINITY else min(4096, hard_limit)
    args += ["/usr/bin/prlimit", "--as=" + str(mem), "--cpu=" + str(LIMITS[stage]),
             "--fsize=" + str(48 << 20), "--nproc=256", f"--nofile={open_files}", "--core=0", "--",
             python, "-I", "-B", "/app/analyze.py", stage]
    if powershell:
        args.append("powershell")
    return args


def run(stage, sample, powershell=False):
    start = time.monotonic()
    started = False
    def result(status, message):
        return {"status": status, "message": message, "raw": {}, "facts": [],
                "elapsed_ms": round((time.monotonic() - start) * 1000), "worker_started": started}
    try:
        with tempfile.TemporaryFile() as filt, tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            write_filter(filt)
            proc = subprocess.Popen(argv(stage, sample, filt.fileno(), powershell), stdin=subprocess.DEVNULL,
                                    stdout=out, stderr=err, pass_fds=(filt.fileno(),), start_new_session=True)
            started = True
            reason = None
            try:
                while proc.poll() is None:
                    if time.monotonic() - start > LIMITS[stage] + 3:
                        reason = "Stage wall-clock limit exceeded."
                    if max(os.fstat(out.fileno()).st_size, os.fstat(err.fileno()).st_size) > OUTPUT_LIMIT:
                        reason = "Output limit exceeded."
                    if reason:
                        break
                    time.sleep(0.035)
            finally:
                if proc.poll() is None:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    proc.wait()
            if reason or max(os.fstat(out.fileno()).st_size, os.fstat(err.fileno()).st_size) > OUTPUT_LIMIT:
                return result("error", reason or "Output limit exceeded.")
            if proc.returncode:
                err.seek(0)
                return result("error", "Worker exit %s. %s" % (proc.returncode, err.read(800).decode(errors="replace")))
            out.seek(0)
            data = loads(out.read(OUTPUT_LIMIT + 1))
            if not isinstance(data, dict) or data.get("status") not in {"ok", "partial", "skipped", "unavailable", "error"}:
                return result("error", "Invalid tool response.")
            facts = data.get("facts")
            if (not isinstance(facts,list) or len(facts)>800 or not isinstance(data.get("raw"),dict)
                or not isinstance(data.get("message"),str)
                or any(not isinstance(f,dict) or f.get("kind") not in FACT_TYPES[stage]
                       or not isinstance(f.get("where"),str) or not isinstance(f.get("note",""),str)
                       or "value" not in f or not valid_fact(f) for f in facts)):
                return result("error", "Evidence does not conform to the stage contract.")
            if data["status"] in ("error", "unavailable", "skipped") and facts:
                return result("error", "Unsuccessful stage supplied evidence.")
            data["elapsed_ms"] = round((time.monotonic() - start) * 1000)
            data["worker_started"] = started
            return data
    except (OSError, ValueError, RuntimeError) as exc:
        return result("error", str(exc)[:500])
