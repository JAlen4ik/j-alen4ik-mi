"""Explain likely roles from typed observations, independently of reputation and the model."""
import re

# Each tuple requires one exact import from EACH group. No filename-only classifier.
PE = [
    ("service", (("StartServiceCtrlDispatcherW","StartServiceCtrlDispatcherA"),("SetServiceStatus","RegisterServiceCtrlHandlerExW","RegisterServiceCtrlHandlerExA","RegisterServiceCtrlHandlerW","RegisterServiceCtrlHandlerA")),
     "The component may be part of a Windows service. Its imports include the service dispatcher and handling of service commands or status.",
     "Compare the file path with the service configuration. Check the service account, installation and start times, software owner and parent process."),
    ("manager", (("OpenSCManagerA","OpenSCManagerW"),("CreateServiceW","CreateServiceA","ChangeServiceConfigW","ChangeServiceConfigA")),
     "The program may configure Windows services. These capabilities also occur in installers and administration tools.",
     "Check the installation request, service changes in the System log and executable path in EDR."),
    ("python", (("Py_Initialize","Py_InitializeEx","Py_InitializeFromConfig"),("PyImport_ImportModule","PyRun_SimpleStringFlags")),
     "Possible role — starting Python components. The file imports interpreter initialization and module load or execution functions.",
     "Identify the installing package and verify related modules, command line and working directory in EDR."),
    ("eventlog", (("RegisterEventSourceW","RegisterEventSourceA"),("ReportEventW","ReportEventA")),
     "The component supports writing to the Windows event log, a common capability of services, applications and monitoring agents.",
     "Verify the registered event source and Application events on this host."),
    ("http", (("WinHttpSendRequest","HttpSendRequestA","HttpSendRequestW"),("WinHttpReadData","WinHttpReceiveResponse","InternetReadFile")),
     "The file may implement an HTTP client. Imports include request sending and response reading.",
     "Compare process network events with proxy logs and expected vendor addresses."),
    ("processes", (("CreateToolhelp32Snapshot",),("Process32First","Process32FirstW"),("Process32Next","Process32NextW")),
     "The imports provide process-list access, which is useful in inventory and diagnostics.",
     "Check whether the file is an authorized administration tool. Review its execution context in EDR."),
    ("dump", (("OpenProcess",),("MiniDumpWriteDump",)),
     "The program may create a process dump, also used by crash-diagnostic tools.",
     "Correlate application crashes and dump creation with tool executions."),
    ("printing", (("OpenPrinterA","OpenPrinterW"),("StartDocPrinterA","StartDocPrinterW","EnumPrintersW","EnumPrintersA")),
     "The import set is compatible with printing or printer management.",
     "Compare the software with the installed driver and print logs."),
]
ELF = [
    ("server", (("bind",),("listen",),("accept","accept4")),
     "The program may accept network connections. Its symbol table contains socket preparation and client acceptance operations.",
     "Check process ownership and listening sockets. Imports do not establish the listening port or external reachability."),
    ("client", (("getaddrinfo",),("connect",)),
     "The program may resolve names and establish connections. Confirm actual network activity independently.",
     "Correlate DNS and process network events for the execution period."),
    ("curl", (("curl_easy_init","curl_multi_init"),("curl_easy_perform","curl_multi_perform")),
     "Possible role — data transfer using libcurl. Direction and destination remain unknown.",
     "Review launch arguments, parent process and network events for the same period."),
    ("directory", (("opendir","fdopendir"),("readdir","readdir64"),("closedir",)),
     "Directory enumeration operations are available, as in ordinary file utilities.",
     "Compare path, owning package and launch arguments with the intended task."),
    ("service", (("sd_notify","sd_notifyf"),("sd_listen_fds","sd_event_loop","sd_watchdog_enabled")),
     "The program may interact with the systemd service manager.",
     "Correlate the executable, unit configuration and service start log."),
    ("compression", (("inflateInit2_","inflateInit_"),("inflate",)),
     "The file uses functions for zlib decompression. Determine the input type separately.",
     "Establish the origin of processed data and review launch arguments."),
]


def paragraph(text, records, source):
    return {"text":text, "evidence_ids":[r["id"] for r in records], "source":source}


def profile(report):
    fmt = report["file"]["format"]
    ev = report["evidence"]
    def rows(kind, stage="structure"):
        return [e for e in ev if e["stage"]==stage and e["kind"]==kind]
    result, todo = [], []
    def add(text, records, source="Fact"):
        if records:
            result.append(paragraph(text,records,source))

    if fmt in ("ELF","PE"):
        types = rows("pe_type" if fmt=="PE" else "elf_type")
        arch = rows("architecture")
        if types:
            t=types[0]["value"]
            if fmt=="PE":
                role="Windows library or loadable module (DLL)" if t["dll"] else {2:"PE for the Windows GUI subsystem",3:"PE for the Windows console subsystem",1:"PE for the Windows native subsystem"}.get(t["subsystem"],"Windows PE module")
            else:
                role=("ELF executable" if "Executable" in t or t.startswith("EXEC") else
                      "Dynamically linked ELF object" if t.startswith("DYN") else "ELF object")
            add(role+(" · "+str(arch[0]["value"])[:64] if arch else "")+".",types[:1]+arch[:1])
        version=rows("pe_version")
        if version:
            meta=version[0]["value"]
            fields=[]
            for key, label in (("ProductName","product"),("FileDescription","description"),("FileVersion","version"),("CompanyName","company"),("OriginalFilename","original filename")):
                if key in meta:
                    fields.append(label+" «"+meta[key][:90]+"»")
            if fields:
                add("The version resource reports "+", ".join(fields)+". These fields are editable. Verify publisher authenticity.",version[:1],"Self-reported metadata")
        banner = rows("usage_text","strings")
        if banner:
            add("The file bytes contain the help string «"+banner[0]["value"]+"». It may belong to an embedded component.",banner[:1],"Self-reported metadata")
        imports={str(e["value"]):e for e in rows("import")}
        roles=0
        for _, groups, description, check in (PE if fmt=="PE" else ELF):
            selected=[next((imports[name] for name in variants if name in imports),None) for variants in groups]
            if all(selected):
                add(description,selected,"Possible role")
                if not todo:
                    todo.append(check)
                roles+=1
                if roles>=2:
                    break
        if not roles:
            libs=rows("import_library" if fmt=="PE" else "elf_library")
            if libs:
                add("Listed dependencies include "+", ".join(str(e["value"])[:70] for e in libs[:3])+". These alone cannot establish the specific purpose.",libs[:3])
            if version and re.search(r"(?i)service|служб", " ".join(version[0]["value"].values())):
                todo.append("The metadata suggests a service-related component. Verify configuration, file path and installer.")
        if fmt=="PE":
            todo.append("Compare hash and version with a trusted distribution. Verify signature validity and expected publisher.")
        else:
            todo.append("Compare content and file path with a reference from the trusted package repository.")
    elif fmt=="ZIP":
        summary=rows("zip_summary","identify")
        if summary:
            v=summary[0]["value"]
            add(f"Central ZIP catalogue — {v['files']} files, {v['encrypted']} flagged as encrypted. Attachment contents were not inspected.",summary)
            for key, meaning in (("zip_mask","A double extension can obscure the attachment type"),("zip_path","The name contains control characters or an unusual path"),("zip_active","The name suggests a program, shortcut or script")):
                matches=rows(key,"identify")
                if matches:
                    add(meaning+" — «"+matches[0]["value"]+"». Check the actual format.",matches[:1])
            if v["active_names"]:
                todo.append("Correlate archive delivery with email events and file appearance in EDR. Submit the contents for separate safe analysis.")
    elif fmt=="PDF":
        pages=rows("pdf_pages")
        if pages:
            add("Page count reported by PDF structure — "+str(pages[0]["value"])+".",pages[:1])
        snippets=rows("pdf_excerpt")
        links=rows("pdf_link")
        if snippets:
            add("Text layer excerpt — «"+snippets[0]["value"][:180]+"».",snippets[:1],"Document text")
        if links:
            add("Annotation link target — «"+links[0]["value"][:200]+"». A visit to this target has not been established.",links[:1])
            todo.append("Compare the link target with the text shown to the recipient. Review proxy events around document opening.")
    elif fmt=="PowerShell":
        help_text=rows("source_help")
        if help_text:
            add("The author describes the task as «"+help_text[0]["value"]+"». Compare this with the code.",help_text[:1],"Author comment")
        for item in rows("source_token")[:2]:
            token=item["value"]
            add(f"The text contains «{token['token']}» ({token['meaning']}). It may be a string or comment. Confirm execution independently.",[item],"Textual signal")
        ops=[r for r in rows("source_statement") if r["value"]["operation"] in {"service_list","machine_info","process_list","local_users","task_list","updates","network_config"}]
        if ops:
            add("The recognized fragment is compatible with system inventory, which is also common in routine administration.",ops[:3],"Possible role")
    elif fmt in ("Text","UTF-16 text","Unknown","OLE","Archive","RTF","Malformed ELF","MZ / unverified PE"):
        detail=rows("format_description","identify")
        if detail:
            add("Content-based format description — «"+" ".join(str(detail[0]["value"]).split())[:165]+"».",detail[:1])
    return result, todo
