"""Read an existing case as an analyst would. All action rows cite stored evidence."""
from .purpose import profile

IDENTITY = {
    "PowerShell": "Text file with a PowerShell script extension.",
    "Word DOCX": "Microsoft Word DOCX document.",
    "Word DOCM": "Microsoft Word DOCM document capable of containing macros.",
    "PE": "Windows executable-format (PE) file.",
    "ELF": "Executable and Linkable Format (ELF) file.",
    "RTF":"Document with an RTF header.",
    "PDF": "Document with a PDF header.",
    "ZIP": "ZIP container.", "Archive": "Archive.",
    "Text": "Text file.", "UTF-16 text": "UTF-16 text file.",
    "OLE": "OLE compound file, a container also used by older or encrypted Office documents.",
}
OPERATIONS = {
    "load_assembly":"The text contains a .NET assembly load command for «{argument}».",
    "machine_info":"Get-ComputerInfo requests computer and OS information.",
    "network_config":"Get-NetIPConfiguration requests network interface settings.",
    "updates":"Get-HotFix requests the installed update list.",
    "local_users":"Get-LocalUser requests local user accounts.",
    "task_list":"Get-ScheduledTask requests registered scheduled tasks.",
    "directory_items":"Get-ChildItem requests items in the current location.",
    "date_read":"Get-Date requests the system date and time.",
    "output": "Write-Output sends the string «{argument}» to output.",
    "console": "Write-Host displays the string «{argument}» to the user.",
    "process_list": "Get-Process requests the list of processes on this computer.",
    "service_list": "Get-Service requests the list of Windows services.",
    "read_item": "Get-Content reads the literal path «{argument}».",
    "hash_item": "Get-FileHash calculates the hash of the file at «{argument}».",
    "vba_message": "Procedure {procedure} contains a MsgBox call. If reached, it displays «{argument}».",
    "vba_shell": "Procedure {procedure} contains a VBA Shell call with argument «{argument}». It requests a program launch.",
    "vba_procedure": "Module {module} declares procedure {procedure}.",
}
SCOPES = {
    "PowerShell": "These commands are from source text. Establish execution and results using PowerShell and EDR events.",
    "PE": "Selected machine-code fragments were inspected. Findings are limited to those fragments. Establish process behavior from EDR.",
    "ELF": "A sample of functions is available. Whether execution reaches these fragments depends on execution conditions.",
    "PDF":"Scanned images, attachments and scripts need separate examination. Visible text and link targets can differ.",
    "RTF":"Byte markers were inspected. RTF objects and external fields need separate examination.",
    "ZIP": "Embedded files require separate analysis.",
    "Archive": "Embedded files require separate analysis.",
    "OLE": "Use an approved legacy Office analyzer or an authorized decrypted copy for this container.",
}
WORD_SCOPE = "Available parts of the main document were inspected. Attachments, compiled VBA and document-opening events require separate verification."


def by_kind(report, kind, stage):
    return [e for e in report["evidence"] if e["kind"] == kind and e["stage"] == stage]


def row(text, *records):
    return {"text": text, "evidence_ids": [e["id"] for e in records]}


def short(text, size=160):
    text = " ".join(str(text).split())
    return text if len(text) <= size else text[:size-1] + "…"


def actions(report):
    statements = by_kind(report, "source_statement", "structure")
    results = []
    for e in statements:
        value = e["value"]
        template = OPERATIONS.get(value["operation"])
        if template and value["operation"] != "vba_procedure":
            results.append(row(template.format_map({k: short(x) for k,x in value.items()}), e))
    return results


def native_actions(report):
    result = []
    imports = {e["value"]: e for e in by_kind(report, "import", "structure")}
    for e in by_kind(report, "assembly_function", "disasm"):
        f = e["value"]
        name = short(f.get("name", ""), 80)
        value = f.get("eax_before_return")
        if isinstance(value, dict) and value.get("register") == "EAX" and type(value.get("value")) is int:
            result.append(row(f"Function {name} writes {value['value']} to the result register and immediately returns.", e))
        if "puts@plt" in f.get("calls", []) and "puts" in imports:
            result.append(row(f"Function {name} calls the puts library function to output a string. Review the call to determine the intended output.", e, imports["puts"]))
    if not result:
        for e in by_kind(report, "capability", "capa")[:2]:
            result.append(row("A capa rule matched the code «" + short(e["value"]) + "».", e))
    if not result:
        for e in by_kind(report, "export", "structure")[:2]:
            result.append(row("The export table declares «" + short(e["value"]) + "». Other programs may reference this export by name.", e))
    return result


def word_actions(report):
    rows = actions(report)
    modules = by_kind(report, "vba_module", "structure")
    links = by_kind(report, "vba_link", "structure")
    if modules:
        names = ", ".join(short(e["value"], 60) for e in modules[:3])
        rows.insert(0, row("VBA source was extracted. Selected modules — " + names + ".", *modules[:3]))
    elif links:
        texts = {
            "none": "The main document part has no relationship to an embedded VBA project.",
            "unlinked": "The package contains a possible VBA part without an established main-document relationship.",
            "declared": "The main document references VBA. Source extraction was unsuccessful in this run.",
            "ambiguous": "The document-to-VBA relationship is ambiguous.",
        }
        if links[0]["value"] in texts:
            rows.append(row(texts[links[0]["value"]], links[0]))
    if modules and not any(e["value"]["operation"] != "vba_procedure" for e in by_kind(report,"source_statement","structure")):
        proc = next(iter(by_kind(report,"source_statement","structure")), None)
        if proc:
            rows.append(row(OPERATIONS["vba_procedure"].format_map(proc["value"]),proc))
    for e in by_kind(report, "document_link", "structure")[:2]:
        rows.append(row("The main text contains a hyperlink to «" + short(e["value"], 240) + "».", e))
    if not modules:
        for e in by_kind(report, "document_text", "structure")[:1]:
            rows.append(row("The document text contains the excerpt «" + short(e["value"]) + "».", e))
    return rows


def explain_behavior(report):
    fmt = report["file"]["format"]
    ident = by_kind(report, "format", "identify")
    office = fmt in ("Word DOCX", "Word DOCM")
    identity = row(IDENTITY.get(fmt, "The file format requires additional review."), *ident[:1])
    observations = word_actions(report) if office else actions(report)
    if fmt in ("PE", "ELF"):
        observations = native_actions(report)
    if not observations and fmt in ("Text", "UTF-16 text"):
        for e in report["indicators"][:2]:
            if e["type"] in ("domain","url","ip"):
                observations.append({"text": "The file bytes contain the string «" + short(e["value"]) + "».", "evidence_ids": e["evidence_ids"]})
    scopes = [WORD_SCOPE if office else SCOPES.get(fmt, "File purpose and actions could not be established from the available data.")]
    structure = next((s for s in report["static_analysis"] if s["id"] == "structure"), {})
    if (office or fmt in ("PowerShell","PDF","PE","ELF")) and structure.get("status") in ("error", "partial", "unavailable"):
        scopes.insert(0, structure.get("message") or "Some content was outside the supported analysis scope.")
    coverage = by_kind(report, "source_coverage", "structure")
    if fmt == "PowerShell" and coverage and coverage[0]["value"].get("complete"):
        count = coverage[0]["value"]["recognized"]
        if count == 1:
            scopes[0] = "The source text was reviewed and one command was recognized. Confirm its execution using host logs."
    reason = report["verdict"]["reason"]
    basis_ids = report["verdict"]["evidence_ids"]
    rule = report["verdict"]["rule"]
    catalog = by_kind(report, "hash_policy", "policy")
    if rule in ("known_bad", "known_good") and catalog:
        source = short(catalog[0]["where"])
        reason = ("The catalogue classifies the exact file copy as " +
                  ("malicious" if rule == "known_bad" else "a reviewed reference") +
                  f". Record source — {source}.")
    elif rule == "wx":
        entries = by_kind(report, "entry_in_wx", "structure")
        if entries:
            name = short(entries[0]["value"], 40)
            reason = f"The entry point falls inside section {name}. Its header permits writing and executing code in the same region."
    elif rule == "unknown":
        basis_ids = [e["id"] for e in (by_kind(report, "sha256", "intake")[:1] + coverage[:1]
                    + by_kind(report, "office_document", "structure")[:1])]
        if any("The catalogue is empty" in c["detail"] for c in report["verdict"].get("checks", [])):
            reason = "The hash catalogue was empty. Reviewed signals do not establish a different verdict."
        else:
            reason = "There is no exact SHA-256 match in the configured catalogue. Reviewed signals do not establish maliciousness or trust."
    purpose,followup = profile(report)
    if fmt=="ZIP":
        identify=next((s for s in report["static_analysis"] if s["id"]=="identify"),{})
        if identify.get("message"):
            scopes.insert(0,identify["message"])
    if fmt in ("PE","ELF") and not report["reverse_engineering"]["functions"]:
        scopes.append("No functions were extracted. This report cannot establish the order of file actions.")
    if fmt=="PE" and by_kind(report,"pe_type","structure") and not by_kind(report,"pe_version","structure"):
        scopes.append("Product details could not be extracted from the version resource.")
    if fmt=="PowerShell" and not observations and not purpose:
        scopes.append("There are no supported commands for a confident description. Review the source in an approved viewer.")
    review=[e for e in by_kind(report,"yara_match","yara") if e.get("note","").startswith("Review ·")]
    for e in review[:2]:
        purpose.append({**row(e["note"].partition(" · ")[2],e),"source":"YARA match"})
    if review:
        scopes.append("YARA matches strings. Matches can belong to separate fragments or comments.")
    if rule=="zip_mask":
        reason = "The archive contains a double-extension name ending in a program, shortcut or script extension. Its contents are still unknown."
    if rule=="macro_open_shell":
        followup.append("Review document delivery, opening in Word and the child process tree in EDR.")
    if office:
        followup.append("For a mail attachment, correlate hash, recipient and delivery time. Review Word opening and child processes on the host.")
        if by_kind(report,"document_link","structure"):
            followup.append("Check the hyperlink target in proxy logs for that time and correlate user or process.")
    elif fmt == "PowerShell":
        followup.append("Find the PowerShell process, command line, parent and user in EDR. If Script Block Logging is available, compare the logged block with the cited line.")
    if rule in ("known_bad","known_good"):
        followup.append("Compare the catalogue source with the quarantine reason and EDR detection details.")
    return {"purpose":purpose, "identity": identity, "observations": observations[:5], "limits": scopes,
            "basis": {"text": reason, "evidence_ids": basis_ids},
            "followup": followup}


def source_attack(report):
    techniques = {
        "service_list": ("T1007","System Service Discovery","Enumerates Windows services",
                         "Compare the initiator with expected diagnostics or inventory activity."),
        "process_list": ("T1057", "Process Discovery", "Lists processes",
                         "Check which process launched PowerShell and whether inventory was expected for the user."),
        "vba_shell": ("T1059.005", "Visual Basic", "VBA source requests a program launch",
                      "Correlate document opening with the Word process tree in EDR."),
    }
    results = []
    for e in by_kind(report, "source_statement", "structure"):
        op = e["value"].get("operation")
        if op not in techniques:
            continue
        tid, name, why, check = techniques[op]
        results.append({"basis": "static_source_candidate", "value": {"id": tid, "technique": name,
                        "rule": why, "location": e["where"], "verify": check},
                        "location": e["where"], "evidence_ids": [e["id"]]})
    return results
