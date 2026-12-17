"""Local, format-scoped YARA scanning. Only literal pattern offsets are retained."""
from hashlib import sha256
from pathlib import Path
import re
import tempfile

SOURCE = Path(__file__).with_name("triage.yar")
VERSION = "2026.12-r1"
PROFILES = {"PE":"pe", "ELF":"elf", "PDF":"pdf", "RTF":"rtf", "PowerShell":"ps"}
LEVELS = {"context":"Context", "review":"Review", "control":"Self-check"}


def inventory():
    data = SOURCE.read_bytes()
    rules = {}
    for name, block in re.findall(r"^rule (\w+) \{\n(.*?)^\}", data.decode("utf-8"), re.M|re.S):
        meta = dict(re.findall(r'^\s*(profile|level|description) = "([^"\n]+)"', block, re.M))
        if name in rules or meta.get("level") not in LEVELS or not meta.get("description") or meta.get("profile") not in {"any", "vba", *PROFILES.values()}:
            raise ValueError("Invalid YARA metadata")
        rules[name] = meta
    if not rules or len(rules) != len(re.findall(rb"^rule\s+",data,re.M)):
        raise ValueError("Could not verify the YARA ruleset inventory")
    return {"version":VERSION,"sha256":sha256(data).hexdigest(),"count":len(rules),
            "levels":{level:sum(r["level"] == level for r in rules.values()) for level in LEVELS}}, rules


def parse(text, path, active):
    found = {}
    current = None
    for line in text.split("\n"):
        if not line:
            continue
        name, _, target = line.partition(" ")
        if name in active and target == str(path) and name not in found:
            current = name
            found[name] = []
            continue
        m = re.match(r"^(0x[0-9a-fA-F]+):(\$[A-Za-z_0-9]+):", line)
        if current is None or not m:
            raise ValueError("Unknown line in YARA output.")
        found[current].append({"offset":int(m[1],16),"pattern":m[2]})
    if any(not locations for locations in found.values()):
        raise ValueError("YARA match has no recorded location.")
    return found


def scan(path, fmt, word, cmd, base, fact):
    package, rules = inventory()
    facts, issues, summaries = [], [], []
    active_set = set()
    raw = {"ruleset":package,"targets":summaries}
    def check(target, profile, label):
        active = {name for name,m in rules.items() if m["profile"] in ("any",profile)}
        cli = cmd(["yara","-f","-s","-a","8","-d","atw_profile="+profile,str(SOURCE),str(target)], 65536)
        record = {"source":label, "profile":profile, "applicable":len(active), "cli":cli}
        summaries.append(record)
        if cli["exit"] or cli["truncated"]:
            issues.append("YARA output is incomplete or interrupted. Check stderr.")
            return
        try:
            found = parse(cli["stdout"],target,active)
        except ValueError as exc:
            issues.append(str(exc))
            return
        if cli["stderr"].strip():
            issues.append("YARA issued a warning. Check stderr.")
        record["matches"] = found
        active_set.update(active)
        for name, offsets in found.items():
            meta = rules[name]
            where = label + " · " + ", ".join(p["pattern"]+" @"+hex(p["offset"]) for p in offsets[:8])
            facts.append(fact("yara_match",name,where, LEVELS[meta["level"]]+" · "+meta["description"]))
    if word:
        _, details, _, errors = word
        modules = details.get("modules", [])
        if errors and not modules:
            issues.append("Only parts of the document were available. VBA source was not extracted.")
        if not modules and not issues:
            return base("skipped","No extracted VBA modules for Word rules.",raw)
        budget = 256 << 10
        with tempfile.TemporaryDirectory() as tmp:
            for i, module in enumerate(modules):
                data = module["source"].encode("utf-8")
                if i >= 8 or len(data)>budget:
                    issues.append("YARA VBA limit — 8 modules and 256 KiB.")
                    break
                budget -= len(data)
                p = Path(tmp)/("vba"+str(i))
                p.write_bytes(data)
                check(p,"vba",module["stream"][:150]+" (UTF-8)")
            if errors and modules:
                issues.append("Only extracted VBA modules were checked.")
    else:
        check(path,PROFILES.get(fmt,"other"),"File bytes")
    raw["applicable"] = len(active_set)
    raw["scanned"] = sum("matches" in s for s in summaries)
    if not raw["scanned"]:
        return base("error" if summaries else "partial", " ".join(dict.fromkeys(issues)) or "No data available.",raw)
    status = "partial" if issues else "ok"
    msg = f"Applicable rules — {len(active_set)} of {len(rules)}. Matches — {len(facts)}."
    if len(active_set)==1:
        msg += " Only the training marker is applicable to this format."
    return base(status, " ".join([msg,*dict.fromkeys(issues)]),raw,facts)
