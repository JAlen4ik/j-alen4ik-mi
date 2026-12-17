"""Extract bounded source statements without invoking an interpreter."""
import re


def fact(kind, value, where, note=""):
    return {"kind": kind, "value": value, "where": where, "note": note}


def source_fact(operation, line, where, **fields):
    return fact("source_statement", {"operation": operation, "line": line, **fields}, where)


def powershell_text(data):
    enc = "utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    return data.decode(enc)


# Only standalone commands with unambiguous literal arguments. Stop at the first
# unsupported construct: subsequent lines could be inside a string, a branch or a definition.
PS_STRING = r"""(?:'((?:[^'\r\n]|'')*)'|"([^"`$\r\n]*)")"""
PS_OUTPUT = re.compile(r"(Write-Output|Write-Host)\s+" + PS_STRING, re.I | re.ASCII)
PS_READ = re.compile(r"(Get-Content|Get-FileHash)\s+-LiteralPath\s+" + PS_STRING, re.I | re.ASCII)
PS_ASSEMBLY = re.compile(r"Add-Type\s+-AssemblyName\s+([A-Za-z][A-Za-z0-9_.]{1,80})",re.ASCII|re.I)
PS_INVENTORY = {"get-process": "process_list", "get-service": "service_list",
                "get-computerinfo":"machine_info","get-netipconfiguration":"network_config",
                "get-hotfix":"updates","get-localuser":"local_users",
                "get-scheduledtask":"task_list","get-childitem":"directory_items",
                "get-date":"date_read"}


def literal(match):
    return match[2].replace("''", "'") if match[2] is not None else match[3]


def powershell(data):
    facts, issues = [], []
    if len(data) > 256 * 1024:
        issues.append("PowerShell source exceeds the 256 KiB analysis limit.")
    else:
        try:
            text = powershell_text(data)
        except UnicodeError:
            issues.append("Could not establish the PowerShell encoding.")
        else:
            # PowerShell recognizes CR/LF as line endings. Unicode line separators
            # inside a string or comment must never be reinterpreted as statements.
            lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
            for number, line in enumerate(lines, 1):
                code = line.strip(" \t")
                if code.lower().startswith("#requires"):
                    issues.append(f"Line {number} defines execution conditions. Review the directive and following commands.")
                    break
                if not code or code.startswith("#"):
                    continue
                where = f"line {number}"
                if len(facts) >= 32 or len(line) > 480:
                    issues.append(f"Parsing limit reached at line {number}.")
                    break
                if any(c in line for c in "‘’‚‛“”„‟"):
                    issues.append(f"Line {number} contains nonstandard quotation marks. The remaining text needs review.")
                    break
                if code.lower() in PS_INVENTORY:
                    item = source_fact(PS_INVENTORY[code.lower()], line, where)
                elif m := PS_ASSEMBLY.fullmatch(code):
                    item = source_fact("load_assembly",line,where,argument=m[1])
                elif m := PS_OUTPUT.fullmatch(code):
                    item = source_fact("output" if m[1].lower() == "write-output" else "console", line,
                                       where, argument=literal(m))
                elif m := PS_READ.fullmatch(code):
                    item = source_fact("read_item" if m[1].lower() == "get-content" else "hash_item", line,
                                       where, argument=literal(m))
                else:
                    issues.append(f"Unsupported syntax begins at line {number}. Review the remaining script.")
                    break
                facts.append(item)
    facts.append(fact("source_coverage", {"language": "PowerShell", "recognized": len(facts),
                                         "complete": not issues}, "source text"))
    # A comment may describe the author's intent, never a confirmed action.
    if len(data)<=256*1024:
        try:
            intro=powershell_text(data).lstrip()
        except UnicodeError:
            intro=""
        if intro.startswith("<#") and "#>" in intro:
            comment=intro[2:intro.index("#>")][:4096]
            synopsis=re.search(r"(?im)^[ \t]*\.synopsis[ \t]*\r?\n[ \t]*([^\r\n]{2,230})",comment)
            if synopsis:
                facts.append(fact("source_help",synopsis[1].strip(),"PowerShell · .SYNOPSIS","Author comment. Does not establish execution."))
        for token,msg in (("[System.Windows.MessageBox]::Show","Windows dialog"),
                          ("Start-Transcript","session logging"), ("Get-WinEvent","Windows event reading"),
                          ("Invoke-WebRequest","web request"),("Expand-Archive","archive extraction"),
                          ("Get-CimInstance","system information query"),("Get-AuthenticodeSignature","digital signature check")):
            m=re.search(re.escape(token)+r"(?![\w-])",intro,re.I)
            if m:
                facts.append(fact("source_token",{"token":m[0],"meaning":msg},"PowerShell · position "+str(m.start()+1)+" after leading whitespace","Includes strings and comments. Text match only."))
    return facts, issues


VBA_PROC = re.compile(r"(?:(?:Private|Public|Friend|Static)\s+)?(?:Sub|Function)\s+([A-Za-z_]\w*)\s*\([^'\n:]*\)(?:\s+As\s+\w+)?", re.I | re.ASCII)
VBA_SIMPLE = re.compile(r'(MsgBox|Shell)\s+"((?:[^"]|"")*)"', re.I | re.ASCII)


def vba_facts(name, stream, text, part):
    facts = []
    where = part + "/VBA/" + stream
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    proc = None
    # A continued statement or conditional-compilation block may change parsing.
    # Keep the extracted source visible even when the short action list stops.
    limited = False
    for i, line in enumerate(lines, 1):
        code = line.strip(" \t")
        if not code or code.startswith("'") or re.match(r"Rem(?:\s|$)", code, re.I):
            continue
        if len(line) > 480 or code.startswith("#") or re.search(r"\s_$", code) or len(facts) >= 24:
            limited = True
            break
        loc = f"{where} · line {i}"
        if m := VBA_PROC.fullmatch(code):
            proc = m[1]
            facts.append(source_fact("vba_procedure", line, loc, module=name, procedure=proc))
        elif re.fullmatch(r"End\s+(?:Sub|Function)", code, re.I):
            proc = None
        elif proc and (m := VBA_SIMPLE.fullmatch(code)):
            kind = "vba_message" if m[1].lower() == "msgbox" else "vba_shell"
            facts.append(source_fact(kind, line, loc, argument=m[2].replace('""', '"'), module=name, procedure=proc))
        elif not re.match(r"^(?:Attribute VB_\w+\s*=|Option\s+(?:Explicit|Private Module|Compare\s+\w+)$)", code, re.I):
            # Unknown constructs may redefine names or change control flow.
            limited = True
            break
    return facts, limited
