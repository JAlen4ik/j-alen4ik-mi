"""Trusted parser adapters for a single untrusted, read-only file."""
from collections import Counter
import hashlib
import ipaddress
import json
import math
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import time

SAMPLE = Path("/input/sample")
GHIDRA = Path("/opt/atw-tools/ghidra/support/analyzeHeadless")
SENSITIVE = ("createremotethread", "writeprocessmemory", "virtualallocex", "ptrace",
             "regsetvalue", "winhttpsendrequest", "internetconnect", "connect", "execve")
NAMES = {"structure": "GNU binutils / PE directories", "strings": "DQ strings",
         "disasm": "GNU objdump", "identify": "file / DQ headers", "yara": "YARA",
         "capa": "capa", "floss": "FLOSS", "die": "Detect It Easy", "ghidra": "Ghidra Headless"}


def base(status, message="", raw=None, facts=None):
    return {"status": status, "message": message, "raw": raw or {}, "facts": facts or []}


def fact(kind, value, where, note=""):
    return {"kind": kind, "value": value, "where": where, "note": note}


def cmd(args, cap=196608):
    """Preserve original output and explicitly flag a truncated stream."""
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        p = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=out, stderr=err)
        try:
            while p.poll() is None:
                if max(out.tell(), err.tell()) > cap:
                    p.kill()
                    break
                time.sleep(.015)
            p.wait()
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()
        size, errsize = out.tell(), err.tell()
        out.seek(0)
        err.seek(0)
        return {"argv": [str(x) for x in args], "exit": p.returncode,
                "stdout": out.read(cap).decode("utf-8", "replace"),
                "stderr": err.read(min(cap, 12000)).decode("utf-8", "replace"),
                "truncated": size > cap or errsize > min(cap, 12000)}


def format_of(b):
    if b[:4] == b"\x7fELF":
        return "ELF" if len(b) >= 52 and b[4] in (1, 2) and b[5] in (1, 2) else "Malformed ELF"
    if b[:2] == b"MZ":
        if len(b) >= 64:
            pe = int.from_bytes(b[60:64], "little")
            if 64 <= pe <= len(b) - 24 and b[pe:pe+4] == b"PE\0\0":
                return "PE"
        return "MZ / unverified PE"
    if b[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return "ZIP"
    if b.startswith((b"\x1f\x8b", b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07", b"BZh", b"\xfd7zXZ\x00")) or b[257:262] == b"ustar":
        return "Archive"
    if b.startswith(bytes.fromhex("d0cf11e0a1b11ae1")):
        return "OLE"
    if b.startswith(b"{\\rtf"):
        return "RTF"
    if b.startswith(b"%PDF-"):
        return "PDF"
    if len(b) > 3 and b[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return "UTF-16 text"
    try:
        # Avoid cutting a multibyte UTF-8 code point at the sampling boundary.
        import codecs
        part = codecs.getincrementaldecoder("utf-8")().decode(b[:4096],final=len(b)<=4096)
        if part and sum(c.isprintable() or c in "\r\n\t" for c in part) / len(part) >= .92:
            return "Text"
    except UnicodeError:
        pass
    return "Unknown"


def identify(b, ps_hint=False):
    raw = cmd(["file", "-b", "--", str(SAMPLE)])
    fmt = format_of(b)
    office_raw, issues = {}, []
    if fmt == "ZIP":
        from word_package import word_package
        result = word_package(b)
        if result:
            fmt, office_raw, _, issues = result
    elif ps_hint and fmt in ("Text", "UTF-16 text"):
        fmt = "PowerShell"
    if b:
        counts = Counter(b)
        entropy = round(-sum(n/len(b) * math.log2(n/len(b)) for n in counts.values()), 3)
    else:
        entropy = 0
    origin = ("[Content_Types].xml and _rels/.rels" if office_raw else
              "text bytes and submitted filename extension" if fmt == "PowerShell" else "headers")
    facts = [fact("format", fmt, origin), fact("format_description", raw["stdout"].strip(), "file -b"),
             fact("entropy", entropy, "whole file", "Entropy in bits per byte. It alone cannot establish packing.")]
    if len(b) >= 4096 and entropy >= 7.5:
        facts.append(fact("packing_hint", "High entropy", "whole file", "Possible compression, encryption or ordinary data."))
    if fmt == "ZIP":
        from documents import zip_catalog
        catalog, more, warnings = zip_catalog(b,fact)
        office_raw["zip"] = catalog
        issues.extend(warnings)
        facts.extend(more)
    return base("partial" if issues or raw["exit"] else "ok", " ".join(issues),
                {"file": raw, "bytes_counted": len(b), "format_basis": origin, **office_raw}, facts)


def pe_headers(b):
    off = struct.unpack_from("<I", b, 60)[0]
    machine, nsec, _, _, _, opts, _ = struct.unpack_from("<HHIIIHH", b, off+4)
    opt = off+24
    if opt+opts > len(b) or opts < 64:
        raise ValueError("Damaged optional header")
    magic = struct.unpack_from("<H", b, opt)[0]
    if magic not in (0x10b, 0x20b):
        raise ValueError("Unknown PE optional header")
    is64 = magic == 0x20b
    arch = {0x8664:"x86-64", 0x14c:"x86", 0xaa64:"AArch64", 0x1c4:"ARM"}.get(machine, hex(machine))
    entry = struct.unpack_from("<I", b, opt+16)[0]
    imagebase = struct.unpack_from("<Q" if is64 else "<I", b, opt+(24 if is64 else 28))[0]
    facts = [fact("architecture", arch, f"COFF @0x{off+4:x}"), fact("entry", hex(entry+imagebase), "AddressOfEntryPoint + ImageBase")]
    characteristics = struct.unpack_from("<H", b, off+22)[0]
    subsystem = struct.unpack_from("<H", b, opt+68)[0] if opts>=70 else 0
    facts.append(fact("pe_type",{"dll":bool(characteristics & 0x2000),"subsystem":subsystem},
                      "COFF Characteristics / OptionalHeader.Subsystem"))
    dirs = opt+(112 if is64 else 96)
    count = struct.unpack_from("<I", b, dirs-4)[0] if dirs <= opt+opts else 0
    cert, certsize = struct.unpack_from("<II", b, dirs+32) if count >= 5 and dirs+40 <= opt+opts else (0,0)
    sig = {"offset": cert, "size": certsize, "status": "absent", "chain": "not_checked"}
    if cert or certsize:
        sig["status"] = "invalid_directory"
        if certsize >= 8 and cert and cert+certsize <= len(b):
            length, rev, typ = struct.unpack_from("<IHH", b, cert)
            sig.update(record_size=length, revision=hex(rev), certificate_type=typ)
            if 8 < length <= certsize and typ == 2:
                sig["status"] = "pkcs7_container_unverified"
                if shutil.which("openssl"):
                    path = Path("/tmp/signature.der")
                    path.write_bytes(b[cert+8:cert+length])
                    certs = cmd(["openssl","pkcs7","-inform","DER","-in",str(path),"-print_certs","-noout"],16000)
                    sig["certificates"] = certs
                    if certs["exit"]:
                        sig["status"] = "malformed_pkcs7"
    facts.append(fact("signature", sig["status"], "PE security directory", "Authenticode digest, revocation and trust chain were not checked."))
    sections = []
    if nsec > 96 or opt+opts+nsec*40 > len(b):
        raise ValueError("Invalid PE section table")
    for i in range(nsec):
        pos = opt+opts+i*40
        name = b[pos:pos+8].split(b"\0")[0].decode("ascii","replace")
        vsz, rva, rawsize = struct.unpack_from("<III", b, pos+8)
        flags = struct.unpack_from("<I",b,pos+36)[0]
        item = {"name":name,"rva":hex(rva),"virtual_size":vsz,"raw_size":rawsize,"flags":hex(flags)}
        sections.append(item)
        facts.append(fact("section", name, f"section[{i}]", item["flags"]))
        if name.upper().startswith("UPX"):
            facts.append(fact("packing_hint", name, f"section[{i}]", "Section name is compatible with UPX."))
        if flags & 0xa0000000 == 0xa0000000:
            facts.append(fact("wx_section", name, f"section[{i}]", "Write and execute flags are set."))
            if rva <= entry < rva+max(vsz,rawsize) and entry:
                facts.append(fact("entry_in_wx", name, hex(entry+imagebase), "Entry point in a W+X section."))
    return {"machine":hex(machine),"sections":sections,"certificate":sig}, facts


def structure(b, fmt):
    warnings=[]
    if fmt == "PE":
        headers, facts = pe_headers(b)
        raw = cmd(["objdump","-p",str(SAMPLE)])
        dll = ""
        in_exports = False
        for line in raw["stdout"].splitlines():
            s = line.strip()
            if "DLL Name:" in s:
                dll = s.partition("DLL Name:")[2].strip()
                facts.append(fact("import_library",dll,"PE import table"))
            elif "Export Address Table" in s or "The Export Tables" in s:
                in_exports = True
                dll = ""
            elif dll:
                m = re.fullmatch(r"([0-9a-fA-F]+)\s+(?:<none>\s+)?(?:(?:0x)?[0-9a-fA-F]+\s+)?([A-Za-z_?$@][\w?$@.]+)",s)
                if m:
                    facts.append(fact("import",m[2],dll+" / "+m[1]))
            elif in_exports:
                m = re.search(r"\[\s*\d+\]\s+(?:\+base\[\s*\d+\]\s+\S+\s+)?([A-Za-z_?$@][\w?$@.]+)$",s)
                if m:
                    facts.append(fact("export",m[1],"PE export table"))
        # Where available, the structured parser handles ordinal/forwarded imports more reliably.
        extra = {}
        try:
            import pefile
        except ImportError:
            pass
        else:
            try:
                pe = pefile.PE(data=b,fast_load=True)
                pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                                                       pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
                imports, exports = [], []
                for lib in getattr(pe,"DIRECTORY_ENTRY_IMPORT",[]):
                    name = (lib.dll or b"?").decode(errors="replace")[:120]
                    for imp in lib.imports:
                        imports.append([name, imp.name.decode(errors="replace")[:200] if imp.name else "#"+str(imp.ordinal), hex(imp.address)])
                        if len(imports)>512:
                            break
                    if len(imports)>512:
                        break
                for sym in getattr(getattr(pe,"DIRECTORY_ENTRY_EXPORT",None),"symbols",[]):
                    exports.append([sym.name.decode(errors="replace")[:200] if sym.name else "#"+str(sym.ordinal),hex(sym.address)])
                    if len(exports)>256:
                        break
                extra = {"pefile_version":pefile.__version__,"imports":imports[:512],"exports":exports[:256]}
                if len(imports)>512 or len(exports)>256:
                    warnings.append("Import or export limit reached.")
                for kind, items in (("import",imports),("export",exports)):
                    if items:
                        facts = [f for f in facts if f["kind"] != kind]
                    elif any(f["kind"]==kind for f in facts):
                        warnings.append("pefile and objdump disagree. Review the tables manually.")
                facts += [fact("import",n,d+" / "+a) for d,n,a in imports[:512]]
                facts += [fact("export",n,a+" RVA") for n,a in exports[:256]]
                pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
                versions = extra["version_info"] = []
                allowed = {"CompanyName","ProductName","FileDescription","FileVersion","OriginalFilename","InternalName","ProductVersion"}
                for block in getattr(pe,"FileInfo",[])[:8]:
                    for group in block[:8]:
                        for table in getattr(group,"StringTable",[])[:8]:
                            row = {}
                            for k,v in table.entries.items():
                                key = k.decode("ascii","ignore")
                                if key in allowed and v:
                                    val = v.decode("utf-8","replace")[:240]
                                    val = " ".join(re.sub(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]"," ",val).split())
                                    if val:
                                        row[key] = val
                            if row and row not in versions and len(versions)<4:
                                versions.append(row)
                                facts.insert(3,fact("pe_version",row,f"PE · VERSIONINFO · table {len(versions)}",
                                               "Self-reported file metadata. Publisher and authenticity remain unverified."))
                pe.close()
            except (pefile.PEFormatError,ValueError,TypeError,AttributeError,IndexError,KeyError,struct.error,OverflowError,RecursionError):
                warnings.append("Part of the PE tables is unavailable. Available details were retained.")
        original = {"headers":headers,"objdump":raw,**extra}
    else:
        raw = cmd(["readelf","-h","-W","-s","-S","-d",str(SAMPLE)])
        facts = []
        for line in raw["stdout"].splitlines():
            if typ:=re.match(r"\s*Type:\s+(.{1,150})",line):
                facts.append(fact("elf_type",typ[1],"ELF · e_type"))
            if lib:=re.search(r"\(NEEDED\).*\[([^\]]{1,150})\]",line):
                facts.append(fact("elf_library",lib[1],"ELF · DT_NEEDED"))
            m = re.match(r"\s*Machine:\s*(.*)",line)
            if m:
                facts.append(fact("architecture",m[1],"ELF e_machine"))
            m = re.match(r"\s*Entry point address:\s*(0x[0-9a-fA-F]+)",line)
            if m:
                facts.append(fact("entry",m[1],"ELF e_entry"))
            sec = re.match(r"\s*\[\s*\d+\]\s+(\.[^\s]+)\s+\S+\s+([a-fA-F0-9]+)",line)
            if sec:
                facts.append(fact("section",sec[1], "VA 0x"+sec[2]))
            m = re.match(r"\s*\d+:\s+([0-9a-fA-F]+)\s+\d+\s+(FUNC|IFUNC|NOTYPE)\s+(GLOBAL|WEAK)\s+\S+\s+(\S+)\s+([^\s]+)",line)
            if m:
                kind = "import" if m[4]=="UND" else "symbol"
                facts.append(fact(kind,m[5].split("@")[0],"UND / symtab" if kind=="import" else "VA 0x"+m[1]))
        original = {"readelf":raw}
    unique = { (f["kind"],str(f["value"]),f["where"]): f for f in facts }
    partial = warnings or raw["truncated"] or raw["exit"] or len(unique)>650
    return base("partial" if partial else "ok"," ".join(warnings or ["Limited structure sample."]) if partial else "", original, list(unique.values())[:650])


ASCII = re.compile(rb"[\x20-\x7e]{4,}")
WIDE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")
URL = re.compile(r"https?://[^\s<>\"'\\]{3,480}", re.I)
DOMAIN = re.compile(r"(?<![\w.-])(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}(?![\w.-])")
IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
IPV6 = re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])")
HASH = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})(?![0-9a-fA-F])")
WINPATH = re.compile(r"(?i)(?:[A-Z]:\\|\\\\[a-z0-9._-]+\\)[^\r\n\"<>|;]{1,238}")
UNIXPATH = re.compile(r"(?<![\w/:])/(?:etc|var|tmp|usr|opt|home)/[A-Za-z0-9_./\-]{1,220}")
REG = re.compile(r"(?i)\b(?:HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)|HK(?:LM|CU|CR|U|CC))\\[^\r\n\";|]{2,235}")
FILENAME = re.compile(r"(?i)(?<![\w.-])[\w.-]{1,90}\.(?:exe|dll|sys|scr|bat|ps1|js|vbs|pdf|docx?|xlsx?|txt|ini|log|bin|so|elf)(?![\w.])")
EXCLUDED_SUFFIXES = {"pyd","path","cfg","ini","ocx","msi","xml","dll","exe","sys","scr","bat","ps1","js","vbs","pdf","doc","docx","xls","xlsx","txt","ini","log","bin","so","elf","data","text","rodata","c","cpp","h","o","pdb","conf","json","py"}


def public_suffix_check():
    # libpsl uses its own in-memory suffix data. Do not request DNS or load a file from the sample.
    import ctypes
    try:
        lib=ctypes.CDLL("libpsl.so.5")
        lib.psl_builtin.restype=ctypes.c_void_p
        lib.psl_is_public_suffix2.argtypes=(ctypes.c_void_p,ctypes.c_char_p,ctypes.c_int)
        ctx=lib.psl_builtin()
        if ctx:
            return lambda suffix: bool(lib.psl_is_public_suffix2(ctx,suffix.encode("ascii"),1|4))
    except (OSError,AttributeError):
        pass
    return None


def strings(b, fmt=None):
    raw, facts, seen = [], [], set()
    suffix_ok=public_suffix_check()
    # Only show an explicit help banner, as a quote. Never derive trust or an action from it.
    banners=[]
    if fmt in ("PE","ELF"):
        m=re.search(rb"(?:^|[\x00\r\n])([Uu][Ss][Aa][Gg][Ee]:[ \t]{1,8}[\x20-\x7e]{3,154})(?=\x00|[\r\n])",b)
        if m:
            text=m[1].decode("ascii")
            where=hex(m.start(1))+" / ascii"
            facts.append(fact("usage_text",text,where,"Embedded help string provided by the file author."))
            banners.append({"offset":m.start(1),"text":text})
    remaining = 300000
    limited = False
    for regex, enc, width in ((ASCII,"ascii",1),(WIDE,"utf-16le",2)):
        for m in regex.finditer(b):
            if len(raw) >= 2200 or remaining<=0:
                limited = True
                break
            if (m.end()-m.start()) > 768*width:
                limited = True
            s = b[m.start():min(m.end(),m.start()+min(768,remaining)*width)].decode(enc)
            remaining -= len(s)
            raw.append({"offset":m.start(),"encoding":enc,"text":s})
            for typ, pat in (("url",URL),("domain",DOMAIN),("ip",IPV4),("ip",IPV6),("hash",HASH),
                             ("registry",REG),("path",WINPATH),("path",UNIXPATH),("filename",FILENAME)):
                for hit in pat.finditer(s):
                    val = hit[0].rstrip(".,;)]} ")
                    if typ=="ip":
                        try:
                            val = str(ipaddress.ip_address(val))
                        except ValueError:
                            continue
                    if typ=="domain" and val.rsplit(".",1)[-1].lower() in EXCLUDED_SUFFIXES:
                        continue
                    if typ in ("domain","hash"):
                        val = val.lower()
                    # Preserve ambiguous names as raw strings instead of inventing DNS evidence.
                    if typ=="domain":
                        if val.startswith(("org.freedesktop.","system.windows.")):
                            continue
                        suffix=val.rsplit(".",1)[-1]
                        if suffix not in {"local","example","test","invalid","localhost","internal","lan","corp"} and suffix_ok and not suffix_ok(suffix):
                            continue
                    key = (typ,val)
                    if key in seen:
                        continue
                    if len(facts)>=240:
                        limited = True
                        continue
                    seen.add(key)
                    at = hex(m.start()+hit.start()*width)+" / "+enc
                    note="String in sample bytes."
                    if typ in ("ip","domain","url"):
                        note="Isolated string in the file." if val.lower()==s.strip().lower() else "Fragment of a string in the file."
                    facts.append(fact("artifact:"+typ,val,at,note))
                    if typ=="filename" and val.lower().endswith(".exe") and len(facts)<240:
                        facts.append(fact("artifact:process_name",val,at,"Possible process name inferred from an extension. Execution was not observed."))
    return base("partial" if limited else "ok","String length or count limit reached." if limited else "",
                {"strings":raw,"usage":banners,"domain_filter":"libpsl" if suffix_ok else "basic","limits":{"count":2200,"total_characters":300000,"characters":768,"unique_artifacts":240}},facts)


def eax_before_ret(instructions):
    """Prove one bounded x86-64 entry path using contiguous objdump lines."""
    path = []
    for line in instructions:
        m = re.fullmatch(r"\s*([0-9a-f]+):\s+(.+?)\s*", line, re.I)
        if not m:
            return None
        op = m[2]
        if not path and op in ("endbr64", "nop"):
            continue
        path.append((m[1],op))
        if len(path) == 2:
            move = re.fullmatch(r"mov[l]?\s+\$(0x[0-9a-f]+|[0-9]+),\s*%eax", path[0][1], re.I)
            if move and re.fullmatch(r"retq?", op):
                value = int(move[1], 0)
                if 0 <= value <= 0xffffffff:
                    return {"register":"EAX", "value":value, "mov_address":"0x"+path[0][0], "ret_address":"0x"+path[1][0]}
            return None
    return None


def disasm():
    raw = cmd(["objdump","-d","--no-show-raw-insn",str(SAMPLE)],210000)
    funcs, current = [], None
    for line in raw["stdout"].splitlines():
        m = re.match(r"^([0-9a-fA-F]+) <(.{1,180})>:$",line)
        if m:
            current = {"address":hex(int(m[1],16)),"name":m[2],"calls":[],"instructions":[]}
            funcs.append(current)
        elif current is not None and line.strip():
            if len(current["instructions"])<10:
                current["instructions"].append(line.strip()[:220])
            c = re.search(r"\b(?:callq?|bl|jal)\s+[^<\n]*<([^>]{1,160})>",line)
            if c and c[1] not in current["calls"] and len(current["calls"])<12:
                current["calls"].append(c[1])
    def priority(f):
        names = [n for n in f["calls"] if any(s in n.lower() for s in SENSITIVE)]
        f["priority_reason"] = "Reference to "+", ".join(names) if names else ("Named entry point" if f["name"] in ("main","_start","WinMain","mainCRTStartup") else "Available direct calls")
        return (-bool(names),-int(f["name"] in ("main","_start","WinMain","mainCRTStartup")),-len(f["calls"]),int(f["address"],16))
    selected = sorted(funcs,key=priority)[:8]
    if re.search(r"file format (?:pei-x86-64|elf64-x86-64)\b", raw["stdout"]):
        for f in selected:
            result = eax_before_ret(f["instructions"])
            if result:
                f["eax_before_return"] = result
    facts = [fact("assembly_function",f,f["address"],f["priority_reason"]) for f in selected]
    return base("partial" if raw["truncated"] or raw["exit"] or not selected else "ok",
                ("objdump output limit reached. " if raw["truncated"] else
                 "objdump could not fully process the file. " if raw["exit"] else
                 "Function boundaries not found. " if not facts else "") +
                "Disassembly sample. Function boundaries depend on symbols and format.", {"objdump":raw}, facts)


def external(stage, fmt="other", word=None):
    binary = {"yara":"yara","capa":"capa","floss":"floss","die":"diec","ghidra":str(GHIDRA)}[stage]
    if not shutil.which(binary):
        return base("unavailable", "Tool not installed — "+binary)
    if stage == "yara":
        if __name__ == "static_tools":
            from yara_scan import scan
        else:
            from artifact_triage.worker.yara_scan import scan
        return scan(SAMPLE,fmt,word,cmd,base,fact)
    if stage == "ghidra":
        out = Path("/tmp/functions.json")
        proj = Path("/tmp/project")
        proj.mkdir()
        args = [binary,str(proj),"dq","-import",str(SAMPLE),"-analysisTimeoutPerFile","95","-max-cpu","2",
                "-scriptPath","/app","-postScript","ATWExport.java",str(out),"-deleteProject"]
        raw = cmd(args,150000)
        if not out.is_file() or out.stat().st_size>180000:
            return base("error","Ghidra did not return valid JSON.",{"cli":raw})
        source = out.read_text()
        obj = json.loads(source)
        facts = [fact("decompiled_function",f,f["address"],"Ghidra DecompileResults") for f in obj["functions"]]
        reasons = [text for yes,text in ((obj.get("analysis_timed_out"),"Ghidra timed out."),
            (obj.get("inventory_capped"),"Function inspection limit reached."),
            (not facts,"No decompiled functions."),
            (any(not f.get("pseudocode") for f in obj["functions"]),"Pseudocode missing for some functions."),
            (any(f.get("truncated") for f in obj["functions"]),"Some pseudocode was truncated."),
            (raw["truncated"] or raw["exit"],"Ghidra output limited or process failed.")) if yes]
        return base("partial" if reasons else "ok"," ".join(reasons),{"cli":raw,"export_json":source},facts)
    args = {"capa":[binary,"-j",str(SAMPLE)],
            "floss":[binary,"-j",str(SAMPLE)],"die":[binary,"-j",str(SAMPLE)]}[stage]
    if stage == "floss":
        help_text = cmd([binary,"--help"],24000)["stdout"]
        selector = next((name for name in ("--string-type", "--only") if name in help_text), None)
        if not selector:
            return base("error","The installed FLOSS CLI does not advertise static-strings-only mode.")
        args = [binary,"-j",selector,"static","--",str(SAMPLE)]
    raw = cmd(args,260000)
    original = {"cli":raw}
    if raw["exit"] or raw["truncated"]:
        return base("partial" if raw["truncated"] else "error","Incomplete CLI output or error.",original)
    facts = []
    try:
        obj = json.loads(raw["stdout"])
        if stage=="capa":
            for name, entry in list(obj["rules"].items())[:100]:
                meta = entry["meta"]
                if meta.get("lib") or meta.get("is_subscope_rule"):
                    continue
                matches = entry.get("matches",[])
                if not matches:
                    continue
                loc = matches[0][0] if isinstance(matches[0],list) else matches[0]
                facts.append(fact("capability",name,"rules/"+name, "Static capa match."))
                for a in meta.get("attack",[])[:8]:
                    if isinstance(a,dict) and re.fullmatch(r"T\d{4}(?:\.\d{3})?",str(a.get("id",""))):
                        facts.append(fact("attack",{"id":a["id"],"technique":a.get("technique",""),"rule":name,"location":loc},
                                          "rules/"+name+"/matches/0","Static technique mapping from a capa rule."))
        elif stage=="floss":
            for typ, rows in obj["strings"].items():
                if isinstance(rows,list):
                    for i,row in enumerate(rows[:40]):
                        if isinstance(row,dict) and isinstance(row.get("string"),str):
                            facts.append(fact("floss_string",row["string"][:480],f"strings/{typ}/{i}",str(row.get("address",row.get("offset","")))))
        elif stage=="die":
            def detections(v):
                if isinstance(v,list):
                    for item in v:
                        yield from detections(item)
                elif isinstance(v,dict):
                    if isinstance(v.get("type"),str) and isinstance(v.get("name"),str):
                        yield v
                    for item in v.values():
                        if isinstance(item,(dict,list)):
                            yield from detections(item)
            for det in list(detections(obj))[:60]:
                facts.append(fact("packing_hint" if "packer" in det["type"].lower() else "die_detection",
                                  det["name"],"detects / "+det["type"],str(det.get("version",""))))
    except (ValueError,TypeError,KeyError,IndexError) as exc:
        return base("error","Unsupported output schema — "+str(exc)[:140],original)
    return base("ok","",original,facts)


def dispatch(stage, ps_hint=False):
    from routing import route
    b = SAMPLE.read_bytes()
    fmt = format_of(b)
    if stage=="identify":
        return identify(b, ps_hint)
    if stage == "yara" and fmt == "ZIP":
        from word_package import word_package
        word = word_package(b, detailed=True)
        if word and word[0].startswith("Word "):
            return external(stage, word[0], word)
        return base("skipped","No extracted Word project.")
    if stage == "structure" and fmt == "PDF":
        from documents import pdf
        return pdf(SAMPLE,cmd,base,fact,shutil.which)
    if stage == "structure" and fmt == "ZIP":
        from word_package import word_package
        result = word_package(b, detailed=True)
        if result:
            _, raw, facts, issues = result
            raw["findings"] = facts
            return base("partial" if issues else "ok", " ".join(issues), raw, facts)
    if stage == "structure" and ps_hint and fmt in ("Text", "UTF-16 text"):
        from source_actions import powershell
        facts, issues = powershell(b)
        return base("partial" if issues else "ok", " ".join(issues), {"findings": facts}, facts)
    decision = route(stage, fmt)
    if decision:
        return base(*decision)
    if stage=="strings":
        return strings(b, fmt)
    if stage=="yara":
        return external(stage, "PowerShell" if ps_hint and fmt in ("Text","UTF-16 text") else fmt)
    if stage=="structure":
        return structure(b,fmt)
    if stage=="disasm":
        return disasm()
    return external(stage)
