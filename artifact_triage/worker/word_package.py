"""Read selected Word package parts in memory inside the worker."""
from io import BytesIO
from pathlib import PurePosixPath
import posixpath
import struct
from urllib.parse import unquote, urlsplit
import xml.etree.ElementTree as ET
try:
    from defusedxml.ElementTree import fromstring as safe_fromstring
    from defusedxml.common import DefusedXmlException
except ImportError:
    safe_fromstring = None
    class DefusedXmlException(ValueError):
        pass
import zipfile
import zlib

if __package__:
    from .source_actions import fact, vba_facts
    from .vba_source import PROJECT_LIMIT, Unsupported, read_modules, require
else:
    from source_actions import fact, vba_facts
    from vba_source import PROJECT_LIMIT, Unsupported, read_modules, require

CT = "{http://schemas.openxmlformats.org/package/2006/content-types}"
PR = "{http://schemas.openxmlformats.org/package/2006/relationships}"
REL_BASES = ("http://schemas.openxmlformats.org/officeDocument/2006/relationships",
             "http://purl.oclc.org/ooxml/officeDocument/relationships")
WORD_NS = ("http://schemas.openxmlformats.org/wordprocessingml/2006/main",
           "http://purl.oclc.org/ooxml/wordprocessingml/main")
WORD_TYPES = {
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml": "Word DOCX",
    "application/vnd.ms-word.document.macroenabled.main+xml": "Word DOCM",
}
VBA_REL = "http://schemas.microsoft.com/office/2006/relationships/vbaProject"
VBA_TYPE = "application/vnd.ms-office.vbaproject"
METADATA_LIMIT = 256 << 10
ERRORS = (DefusedXmlException, ValueError, RuntimeError, EOFError, ET.ParseError, struct.error, zipfile.BadZipFile, zlib.error, LookupError)


def part_bytes(z, path, limit):
    require(path in z.NameToInfo, "The referenced part is missing from the package.")
    item = z.getinfo(path)
    require(not item.flag_bits & 1 and item.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED),
            "The part is encrypted or uses unsupported compression.")
    require(item.file_size <= limit, "Document part exceeds the read limit.")
    with z.open(item) as stream:
        data = stream.read(limit+1)
    require(len(data) == item.file_size, "Incorrect document part size.")
    return data


def xml_part(z, path, limit=METADATA_LIMIT):
    require(safe_fromstring is not None,
            "The worker needs python3-defusedxml to inspect OOXML.")
    return safe_fromstring(part_bytes(z, path, limit), forbid_dtd=True,
                           forbid_entities=True, forbid_external=True)


def target_part(owner, target):
    target = unquote(target)
    require(target and not any(c in target for c in ("\\", "\0", "?", "#", ":")) and not target.startswith("//"),
            "Ambiguous path to document part.")
    base = "" if target.startswith("/") else posixpath.dirname(owner)
    path = posixpath.normpath(posixpath.join(base, target.lstrip("/")))
    require(path not in ("", ".", "..") and not path.startswith("../"), "Relationship target outside the package.")
    return path


def rels(z, path):
    root = xml_part(z, path)
    require(root.tag == PR+"Relationships", "Invalid relationship root.")
    rows = root.findall(PR+"Relationship")
    require(len(rows) <= 2048, "Word relationship limit exceeded.")
    result = {}
    for row in rows:
        key = row.get("Id")
        require(key and key not in result and row.get("Type") and row.get("Target"), "Ambiguous Word relationship.")
        require(row.get("TargetMode", "Internal") in ("Internal", "External"), "Unknown Word target mode.")
        result[key] = row.attrib
    return result


def read_main(z, main, relations, facts, issues):
    doc = xml_part(z, main, 2 << 20)
    ns = next((uri for uri in WORD_NS if doc.tag == "{"+uri+"}document"), None)
    require(ns, "The main part is not recognized as a Word document.")
    tag = "{"+ns+"}"
    body = doc.find(tag+"body")
    require(body is not None, "Main document body unavailable.")
    texts = []
    for index, node in enumerate(body.iter(tag+"t"), 1):
        if node.text and node.text.strip():
            texts.append((index, node.text.strip()[:240]))
            if len(texts) == 2:
                break
    for index, text in texts:
        facts.append(fact("document_text", text, f"{main} · w:t[{index}]"))
    count = 0
    seen = set()
    for el in body.iter(tag+"hyperlink"):
        ref = next((el.get("{"+r+"}id") for r in REL_BASES if el.get("{"+r+"}id")), None)
        if not ref or ref in seen:
            continue
        relation = relations.get(ref)
        if not relation:
            issues.append("A hyperlink has no matching relationship record.")
            break
        if (relation["Type"] not in {r+"/hyperlink" for r in REL_BASES}
                or relation.get("TargetMode") != "External"):
            continue
        url = relation["Target"]
        if len(url) > 512 or any(ord(c) < 32 or c.isspace() for c in url):
            continue
        try:
            parsed = urlsplit(url)
            valid = parsed.scheme in ("http", "https") and bool(parsed.hostname) and not parsed.username and not parsed.password
        except ValueError:
            valid = False
        if valid:
            facts.append(fact("document_link", url, f"{main} · w:hyperlink → {ref}",
                              "Address from an external relationship referenced by the main document text."))
            count += 1
        seen.add(ref)
        if count >= 12:
            issues.append("Showing the first 12 external HTTP(S) links.")
            break


def read_word(z, detailed):
    entries = z.infolist()
    if "[Content_Types].xml" not in z.NameToInfo or "_rels/.rels" not in z.NameToInfo:
        return None
    require(len(entries) <= 2048 and len({i.filename.casefold() for i in entries}) == len(entries),
            "Too many or duplicate ZIP part names.")
    root = xml_part(z, "[Content_Types].xml")
    require(root.tag == CT+"Types", "OOXML content types could not be confirmed.")
    overrides, defaults = {}, {}
    for el in root:
        if el.tag == CT+"Override":
            store, key = overrides, target_part("", el.get("PartName", ""))
        elif el.tag == CT+"Default":
            store, key = defaults, el.get("Extension", "").lower()
        else:
            continue
        require(key and key not in store, "Ambiguous OOXML content type declaration.")
        store[key] = el.get("ContentType", "").lower()
    main_parts = [r for r in rels(z, "_rels/.rels").values()
                  if r["Type"] in {v+"/officeDocument" for v in REL_BASES} and r.get("TargetMode") != "External"]
    if len(main_parts) != 1:
        return None
    main = target_part("", main_parts[0]["Target"])
    fmt = WORD_TYPES.get(overrides.get(main))
    if not fmt or main not in z.NameToInfo:
        return None
    raw = {"main_part": main, "main_content_type": overrides[main], "main_relationship": main_parts[0]}
    facts = [fact("office_document", {"format": fmt, "main_part": main, "content_type": overrides[main]},
                  "[Content_Types].xml and _rels/.rels")]
    issues = []
    if not detailed:
        return fmt, raw, facts, issues

    p = PurePosixPath(main)
    relfile = str(p.parent/"_rels"/(p.name+".rels"))
    relations = rels(z, relfile) if relfile in z.NameToInfo else {}
    try:
        read_main(z, main, relations, facts, issues)
    except ERRORS as exc:
        issues.append(f"Main text only partially parsed. {str(exc)[:180]}")
    candidates = [r for r in relations.values() if r["Type"] == VBA_REL]
    if not candidates:
        leftovers = any(v == VBA_TYPE for v in (*overrides.values(), *defaults.values())) or any(
            i.filename.rsplit("/", 1)[-1].lower() == "vbaproject.bin" for i in entries)
        facts.append(fact("vba_link", "unlinked" if leftovers else "none", relfile if relations else main,
                          "Checked main Word part relationship to the VBA project."))
        if leftovers:
            issues.append("A possible VBA part lacks a relationship to the main document.")
        return fmt, raw, facts, issues
    if len(candidates) != 1 or candidates[0].get("TargetMode") == "External":
        facts.append(fact("vba_link", "ambiguous", relfile))
        issues.append("VBA relationship is ambiguous or points outside the package.")
        return fmt, raw, facts, issues
    relation = candidates[0]
    raw["vba_relationship"] = relation
    facts.append(fact("vba_link", "declared", relfile + " · " + relation["Id"],
                      "Main Word part references a VBA project."))
    try:
        path = target_part(main, relation["Target"])
        kind = overrides.get(path, defaults.get(PurePosixPath(path).suffix[1:].lower()))
        require(kind == VBA_TYPE, "The VBA content type is missing or conflicts with the relationship.")
        data = part_bytes(z, path, PROJECT_LIMIT)
        modules = raw["modules"] = []
        truncated = False
        for name, stream, source in read_modules(data):
            loc = path + "/VBA/" + stream
            # All source lines stay in raw even when no instruction is recognized.
            modules.append({"module": name, "stream": loc, "source": source})
            facts.append(fact("vba_module", name, loc, "Extracted VBA module source."))
            rows, partial = vba_facts(name, stream, source, path)
            room = max(0, 140-len(facts))
            facts.extend(rows[:room])
            truncated |= partial or len(rows) > room
        if truncated:
            issues.append("Some VBA constructs are unsupported. Extracted source remains available.")
    except ERRORS as exc:
        issues.append(f"VBA source analysis limited. {str(exc)[:180]}")
    return fmt, raw, facts, issues


def word_package(data, detailed=False):
    if b"[Content_Types].xml" not in data:
        return None
    try:
        with zipfile.ZipFile(BytesIO(data)) as z:
            return read_word(z, detailed)
    except ERRORS as exc:
        return "ZIP", {}, [], [f"Could not confirm OOXML structure. {str(exc)[:180]}"]
