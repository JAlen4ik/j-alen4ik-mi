"""Bounded static document readers. No archive member is written to disk."""
from collections import Counter
from io import BytesIO
from urllib.parse import urlsplit
from zipfile import BadZipFile, ZipFile
import re

MASKED = re.compile(r"\.(?:docx?|docm|xlsx?|xlsm|pptx?|pdf|rtf|txt|jpe?g|png|gif|csv)\s*\.(?:exe|scr|com|pif|bat|cmd|vbs|js|hta|lnk|ps1|msi)$",re.I|re.ASCII)
ACTIVE = re.compile(r"\.(?:exe|scr|com|pif|bat|cmd|vbs|js|hta|lnk|ps1|msi)$",re.I|re.ASCII)
BIDI = re.compile(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]")


def clean(text, n=200):
    return " ".join(BIDI.sub(" ",text).split())[:n]


def zip_catalog(data, fact):
    raw, facts, issues = {}, [], []
    try:
        with ZipFile(BytesIO(data)) as z:
            # Do not use extract(), open() or a pathname supplied by the archive.
            entries = z.infolist()
            if len(entries)>4096:
                return {}, [], ["The ZIP contains more than 4096 entries. Inventory skipped."]
            members = [x for x in entries if not x.is_dir()]
            summary = {"files": len(members), "encrypted": sum(bool(i.flag_bits & 1) for i in members),
                       "declared_bytes": sum(i.file_size for i in members)}
            raw = {"summary":summary, "members":[]}
            warnings, names = [], Counter()
            for i, info in enumerate(entries):
                if info.is_dir():
                    continue
                original = info.orig_filename
                path = original.replace("\\","/")
                name = path.split("/")[-1].rstrip(" .")
                names[path.casefold()] += 1
                odd = bool(BIDI.search(original) or ".." in path.split("/") or path.startswith("/") or re.match("^[A-Za-z]:",path))
                masked = bool(MASKED.search(name))
                active = bool(ACTIVE.search(name))
                if len(raw["members"]) < 96:
                    raw["members"].append({"index":i,"name":original[:300],"size":info.file_size,"encrypted":bool(info.flag_bits & 1)})
                if odd or masked or active:
                    label = "zip_mask" if masked else "zip_path" if odd else "zip_active"
                    display = clean(path,300) if len(path)<=300 else "…"+clean(path[-299:],299)
                    warnings.append(fact(label,display,f"ZIP · entry {i+1}", "Central catalogue name. Attachment contents were not inspected."))
            summary["active_names"] = sum(x["kind"] in ("zip_active","zip_mask") for x in warnings)
            summary["repeated_names"] = sum(n>1 for n in names.values())
            facts.append(fact("zip_summary",summary,"ZIP · central catalogue"))
            warnings.sort(key=lambda f:{"zip_mask":0,"zip_path":1,"zip_active":2}[f["kind"]])
            facts.extend(warnings[:24])
            if len(warnings)>24 or len(members)>96:
                issues.append("Names reviewed from catalogue metadata. Up to 96 names and 24 flagged entries retained.")
            if summary["repeated_names"]:
                issues.append("ZIP paths repeat when compared case-insensitively.")
    except (BadZipFile,ValueError,RuntimeError,NotImplementedError,OSError,OverflowError):
        issues.append("The header resembles ZIP but the catalogue could not be read.")
    return raw,facts,issues


def pdf(path, cmd, base, fact, which):
    if not which("pdfinfo") and not which("pdftotext"):
        return base("unavailable","Install poppler-utils in Linux to inspect PDF pages.")
    raw, facts, issues = {}, [], []
    pages, limit = None, 8
    if which("pdfinfo"):
        info = raw["metadata"] = cmd(["pdfinfo",str(path)],32768)
        if info["exit"] or info["truncated"]:
            return base("partial","PDF metadata could not be read. Check document integrity and protection.",raw)
        match=re.search(r"^Pages:\s+(\d{1,8})\s*$",info["stdout"],re.M)
        if match:
            pages=int(match[1])
            limit=min(8,max(1,pages))
            facts.append(fact("pdf_pages",pages,"pdfinfo · Pages"))
            if pages>limit:
                issues.append("Text and link extraction was limited to the first 8 pages.")
        links = raw["annotations"] = cmd(["pdfinfo","-f","1","-l",str(limit),"-url",str(path)],49152)
        if links["exit"] or links["truncated"]:
            issues.append("PDF link list is incomplete.")
        else:
            seen=set()
            for line in links["stdout"].split("\n"):
                m=re.fullmatch(r"\s*(\d{1,7})\s+Annotation\s+(https?://[^\s]{1,500})\s*",line,re.I)
                if not m or not 1<=int(m[1])<=limit:
                    continue
                try:
                    url=urlsplit(m[2])
                    if not url.hostname or url.username is not None or BIDI.search(m[2]) or "\\" in m[2]:
                        continue
                    _=url.port
                except ValueError:
                    continue
                if m.groups() in seen:
                    continue
                if len(seen)>=16:
                    issues.append("Only the first 16 link targets are shown.")
                    break
                seen.add(m.groups())
                facts.append(fact("pdf_link",m[2],"PDF · page "+m[1]+" · annotation","Link target reported by pdfinfo. A visit was not observed."))
    else:
        issues.append("pdfinfo unavailable. Page count and annotations were not checked.")
    if which("pdftotext"):
        text = raw["pages"] = cmd(["pdftotext","-f","1","-l",str(limit),"-enc","UTF-8",str(path),"-"],65536)
        if text["exit"] or text["truncated"]:
            issues.append("Text is incomplete or exceeds 64 KiB.")
        if not text["exit"] or text["truncated"]:
            for n,body in enumerate(text["stdout"].split("\f")[:limit],1):
                excerpt=clean(body,280)
                if excerpt:
                    facts.append(fact("pdf_excerpt",excerpt,f"PDF · page {n} · text layer","Text excerpt. Visible address and link target may differ."))
        if not any(f["kind"]=="pdf_excerpt" for f in facts):
            issues.append("Text layer unavailable. Scanned documents may need OCR.")
    else:
        issues.append("pdftotext unavailable. Page text was not checked.")
    if any(x.get("stderr","").strip() for x in raw.values()):
        issues.append("Poppler issued diagnostics. Review the original output.")
    return base("partial" if issues else "ok"," ".join(issues) or f"Text and HTTP(S) link targets inspected on up to {limit} pages.",raw,facts)
