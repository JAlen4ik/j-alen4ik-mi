"""Shape checks for normalized evidence received from an isolated worker."""
import math
import re

_TEXT = {
    "format", "format_description", "packing_hint", "zip_mask", "zip_path", "zip_active",
    "source_help", "pdf_link", "pdf_excerpt", "elf_type", "elf_library", "document_text",
    "document_link", "vba_link", "vba_module", "architecture", "entry", "signature",
    "section", "wx_section", "entry_in_wx", "import_library", "import", "export", "symbol",
    "usage_text", "yara_match", "floss_string", "capability", "die_detection",
}
_FORMATS = {"PE", "ELF", "PowerShell", "Word DOCX", "Word DOCM", "Text", "UTF-16 text",
            "PDF", "ZIP", "Archive", "OLE", "RTF", "Unknown", "Malformed ELF", "MZ / unverified PE"}
_OPERATIONS = {
    "load_assembly": ("argument",), "output": ("argument",), "console": ("argument",),
    "read_item": ("argument",), "hash_item": ("argument",),
    "vba_message": ("module","procedure","argument"), "vba_shell": ("module","procedure","argument"),
    "vba_procedure": ("module","procedure"),
    "process_list": (), "service_list": (), "machine_info": (), "network_config": (),
    "updates": (), "local_users": (), "task_list": (), "directory_items": (), "date_read": (),
}


def _text(value, limit=16384):
    return isinstance(value,str) and len(value)<=limit


def _count(value):
    return type(value) is int and value >= 0


def _strings(value, limit=64):
    return isinstance(value,list) and len(value)<=limit and all(_text(s) for s in value)


def valid_fact(row):
    """The parent has already checked the top-level fields and allowed kind for the stage."""
    kind, value = row["kind"], row["value"]
    if not _text(row["where"],8192) or not _text(row.get("note",""),8192):
        return False
    if kind == "format":
        return isinstance(value,str) and value in _FORMATS
    if kind in _TEXT or kind.startswith("artifact:"):
        return _text(value)
    if kind == "pdf_pages":
        return _count(value)
    if kind == "entropy":
        return type(value) in (float,int) and math.isfinite(value) and 0<=value<=8
    if not isinstance(value,dict):
        return False
    if kind == "zip_summary":
        return all(_count(value.get(k)) for k in ("files","encrypted","declared_bytes","active_names","repeated_names"))
    if kind == "pe_type":
        return type(value.get("dll")) is bool and _count(value.get("subsystem"))
    if kind == "pe_version":
        return len(value)<=8 and all(_text(k,64) and _text(v,1000) for k,v in value.items())
    if kind == "source_token":
        return all(_text(value.get(k)) for k in ("token","meaning"))
    if kind == "source_statement":
        op = value.get("operation")
        return (_text(op,64) and op in _OPERATIONS and _text(value.get("line"))
                and all(_text(value.get(k)) for k in _OPERATIONS[op]))
    if kind == "source_coverage":
        return _text(value.get("language")) and _count(value.get("recognized")) and type(value.get("complete")) is bool
    if kind == "office_document":
        return all(_text(value.get(k)) for k in ("format","main_part","content_type"))
    if kind == "attack":
        return (_text(value.get("id"),32) and re.fullmatch(r"T\d{4}(?:\.\d{3})?",value["id"]) is not None
                and _text(value.get("technique")) and _text(value.get("rule")))
    if kind in ("assembly_function","decompiled_function"):
        if not (_text(value.get("name")) and _text(value.get("address")) and _strings(value.get("calls"))):
            return False
        if kind == "decompiled_function":
            return _text(value.get("pseudocode"))
        if not _strings(value.get("instructions")):
            return False
        ret = value.get("eax_before_return")
        return ret is None or (isinstance(ret,dict) and ret.get("register")=="EAX"
            and _count(ret.get("value")) and ret["value"]<=0xffffffff
            and all(_text(ret.get(k)) for k in ("mov_address","ret_address")))
    return False
