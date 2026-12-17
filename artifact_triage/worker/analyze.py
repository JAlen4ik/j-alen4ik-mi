"""Static worker entry point. Invoked exclusively inside bubblewrap."""
import errno
import json
import os
from pathlib import Path
import socket
import shutil
import importlib.util
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from yara_scan import inventory
from static_tools import dispatch, base, SAMPLE, GHIDRA, cmd


def doctor():
    blocked = False
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM):
            pass
    except OSError as exc:
        blocked = exc.errno in (errno.EPERM, errno.EACCES)
    readonly = False
    try:
        with open(SAMPLE, "ab"):
            pass
    except OSError:
        readonly = True
    caps = next((x.split()[1] for x in Path("/proc/self/status").read_text().splitlines()
                 if x.startswith("CapEff:")), "unknown")
    passed = blocked and readonly and SAMPLE.is_file() and os.access(SAMPLE, os.R_OK) and int(caps, 16) == 0 and not Path("/mnt/c").exists()
    availability = {n: bool(shutil.which(n)) for n in ("file","readelf","objdump","yara","capa","floss","diec","pdfinfo","pdftotext")}
    availability["defusedxml"] = importlib.util.find_spec("defusedxml") is not None
    availability.update(ghidra=bool(shutil.which(str(GHIDRA))),pefile=importlib.util.find_spec("pefile") is not None)
    versions = {n: cmd([n,"--version"],4096)["stdout"].splitlines()[0] for n in ("file","readelf","objdump") if availability[n]}
    for name, flag in (("yara","--version"),("pdfinfo","-v"),("pdftotext","-v")):
        if availability[name]:
            probe=cmd([name,flag],4096)
            versions[name]=(probe["stdout"] or probe["stderr"] or "unknown").splitlines()[0][:120]
    try:
        ruleset = inventory()[0]
    except (ValueError,OSError) as exc:
        ruleset = {"error": str(exc)[:150]}
    passed = passed and all(availability[n] for n in ("file","readelf","objdump"))
    profile = os.getenv("ATW_ISOLATION_PROFILE","unknown")
    message = ("Isolation probes passed (network namespace and seccomp)." if profile == "netns" else
               "LAB PROFILE: socket filter only, no separate network namespace. Use benign fixtures.")
    return base("ok" if passed else "error", message if passed else "Isolation or required tool check failed.",
                {"socket_blocked": blocked, "sample_read_only": readonly, "cap_eff": caps,
                 "isolation_profile": os.getenv("ATW_ISOLATION_PROFILE","unknown"), "host_mount_visible": Path("/mnt/c").exists(), "uid": os.getuid(),"available":availability,"versions":versions,"ruleset":ruleset})


if __name__ == "__main__":
    try:
        payload = doctor() if sys.argv[1] == "doctor" else dispatch(sys.argv[1], sys.argv[2:] == ["powershell"])
    except Exception as exc:
        payload = base("error", type(exc).__name__ + ": " + str(exc)[:600])
    print(json.dumps(payload, ensure_ascii=False, allow_nan=False))
