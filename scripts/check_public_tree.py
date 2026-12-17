"""Conservative source-release gate. It does not replace rights/history review."""
import argparse
import ipaddress
from pathlib import Path
import re
import subprocess
import sys

ROOT_FILES = {
    "README.md", "AGENTS.md", "LICENSE", "LICENSE.proposed", "NOTICE", "NOTICE.proposed",
    "THIRD_PARTY_NOTICES.md", "CONTRIBUTING.md", "SECURITY.md",
    "CODE_OF_CONDUCT.md", "CHANGELOG.md", "ROADMAP.md", "pyproject.toml",
    "requirements.txt", "requirements-test.txt", "requirements-linux-py312.lock",
    ".gitignore", ".editorconfig", "SHA256SUMS",
}
TEXT_TYPES = {".py", ".md", ".json", ".html", ".css", ".js", ".mjs", ".yar",
              ".java", ".c", ".s", ".yml", ".yaml", ".toml", ".txt", ".lock"}
SYNTHETIC_DATA = {"tests/data/ATW_sample_report.json", "tests/data/model-suite.json"}
IMAGES = {"docs/images/summary.png"}  # reviewed and re-encoded synthetic screenshot
PRIVATE_PARTS = {"objects", "staging", "quarantine", "uploads", "cases", "runtime",
                 "local-data", "results", "reports", "artifacts", "samples", "behavior",
                 "__pycache__", ".venv", "venv", "node_modules"}
SECRET_PATTERNS = {
    "private key": r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----",
    "GitHub credential": r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b",
    "AWS access key": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    "API credential": r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{24,}\b",
    "Slack credential": r"\bxox[baprs]-[A-Za-z0-9-]{12,}\b",
    "URL userinfo": r"(?i)https?://[^/\s<>]{1,128}:[^/@\s<>]{1,128}@",
}
RE_IP = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
EXAMPLE_NETS = tuple(ipaddress.ip_network(s) for s in
                     ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))
NETWORK_TESTS = {
    "artifact_triage/ai.py": {"10.0.0.0", "172.16.0.0", "192.168.0.0"},
    "tests/test_workbench.py": {"10.0.0.1", "169.254.169.254", "8.8.8.8"},
    "scripts/check_public_tree.py": {"10.0.0.0", "172.16.0.0", "192.168.0.0",
                                     "10.0.0.1", "169.254.169.254", "8.8.8.8"},
}

def allowed(name):
    path = Path(name)
    if name in ROOT_FILES or name in SYNTHETIC_DATA or name in IMAGES:
        return True
    if len(path.parts) < 2 or path.parts[0] not in (
        "artifact_triage", "config", "fixtures", "scripts", "tests", "docs",
        "security", ".github",
    ):
        return False
    if any(part in PRIVATE_PARTS or part.startswith(".env") for part in path.parts):
        return False
    if path.parts[0] == "fixtures" and path.parts[1] != "src":
        return False
    if path.parts[0] == "config" and name != "config/policy.json":
        return False
    if path.parts[:2] == ("tests", "data"):
        return False
    return path.suffix in TEXT_TYPES

def selected(root, tracked):
    if tracked:
        raw = subprocess.check_output(["git", "-C", str(root), "ls-files", "-z"])
        return sorted(set(x.decode("utf-8") for x in raw.split(b"\0") if x))
    return sorted(str(p.relative_to(root)) for p in root.rglob("*")
                  if (p.is_file() or p.is_symlink()) and ".git" not in p.relative_to(root).parts)

def check(root, tracked=False):
    issues = []
    names = selected(root, tracked)
    if not names:
        issues.append((".", "No source files were selected"))
    for name in names:
        p = root / name
        if (not allowed(name) or p.is_symlink() or not p.is_file()
            or not p.resolve().is_relative_to(root)
            or any(q.is_symlink() for q in p.parents if q != root)):
            issues.append((name, "Unreviewed path, non-file or symbolic link"))
            continue
        if p.stat().st_size > 2 * 1024 * 1024:
            issues.append((name, "Unexpected size for a source artifact"))
            continue
        if name in IMAGES:
            if p.read_bytes()[:8] != b"\x89PNG\r\n\x1a\n":
                issues.append((name, "Invalid screenshot format"))
            continue  # must still be visually reviewed before the release
        try:
            s = p.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            issues.append((name, "Non-UTF-8 source artifact"))
            continue
        if "\x00" in s:
            issues.append((name, "Unexpected binary bytes"))
            continue
        for label, pattern in SECRET_PATTERNS.items():
            if re.search(pattern, s):
                issues.append((name, "Possible " + label))
        for v in set(RE_IP.findall(s)):
            try:
                a = ipaddress.ip_address(v)
            except ValueError:
                continue
            if (not a.is_loopback and not any(a in n for n in EXAMPLE_NETS)
                and v not in NETWORK_TESTS.get(name, set())):
                issues.append((name, "Unexpected IPv4 literal; review provenance"))
    # The shipped default catalogue must have no classifications or IOCs.
    try:
        import json
        if json.loads((root / "config/policy.json").read_text()) != {"hashes": [], "indicators": []}:
            issues.append(("config/policy.json", "Default catalogue must be empty"))
    except (OSError, ValueError):
        issues.append(("config/policy.json", "Invalid or missing default catalogue"))
    return names, issues

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--tracked", action="store_true", help="Inspect Git-tracked working-tree files")
    args = parser.parse_args()
    names, issues = check(args.root.resolve(), args.tracked)
    for name, reason in issues:
        # Print paths and categories only, never matched values.
        print(f"REVIEW {name}: {reason}", file=sys.stderr)
    print(f"Source review gate: {len(names)} files, {len(issues)} findings")
    return int(bool(issues))

if __name__ == "__main__":
    raise SystemExit(main())
