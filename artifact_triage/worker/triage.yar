// ATW 0.2.7. For a standalone scan supply -d atw_profile=pe (or elf, ps, vba, rtf, pdf, other).

rule ATW_training_marker {
    meta:
        profile = "any"
        level = "control"
        description = "ATW training marker. Used only for self-checks."
    strings:
        $marker = "ATW_SYNTHETIC_RECORD_V1" ascii wide
    condition:
        $marker
}

rule ATW_UPX_section_marker {
    meta:
        profile = "pe"
        level = "context"
        description = "PE contains both UPX section names. Check the section table and build provenance."
    strings:
        $s0_0 = "UPX0" ascii
        $s1_0 = "UPX1" ascii
    condition:
        atw_profile == "pe" and $s0_0 and $s1_0
}

rule ATW_PE_service_dispatch {
    meta:
        profile = "pe"
        level = "context"
        description = "Windows service-related function names appear together. Review imports and service configuration."
    strings:
        $s0_0 = "StartServiceCtrlDispatcherW" ascii
        $s0_1 = "StartServiceCtrlDispatcherA" ascii
        $s1_0 = "SetServiceStatus" ascii
    condition:
        atw_profile == "pe" and ($s0_0 or $s0_1) and $s1_0
}

rule ATW_PE_remote_memory {
    meta:
        profile = "pe"
        level = "review"
        description = "Memory-write and thread-creation API names co-occur. Check imports and tool purpose."
    strings:
        $s0_0 = "WriteProcessMemory" ascii
        $s1_0 = "CreateRemoteThread" ascii
    condition:
        atw_profile == "pe" and $s0_0 and $s1_0
}

rule ATW_PE_process_snapshot {
    meta:
        profile = "pe"
        level = "review"
        description = "Process opening and dump-creation API names appear. Crash diagnosis is possible. Correlate EDR."
    strings:
        $s0_0 = "OpenProcess" ascii
        $s1_0 = "MiniDumpWriteDump" ascii
    condition:
        atw_profile == "pe" and $s0_0 and $s1_0
}

rule ATW_PE_input_hooks {
    meta:
        profile = "pe"
        level = "review"
        description = "Hook and key-state API names appear. They also occur in hotkey utilities."
    strings:
        $s0_0 = "SetWindowsHookExW" ascii
        $s0_1 = "SetWindowsHookExA" ascii
        $s1_0 = "GetAsyncKeyState" ascii
    condition:
        atw_profile == "pe" and ($s0_0 or $s0_1) and $s1_0
}

rule ATW_PE_http_client {
    meta:
        profile = "pe"
        level = "context"
        description = "WinHTTP request and response function names match. Review addresses in proxy logs."
    strings:
        $s0_0 = "WinHttpOpenRequest" ascii
        $s1_0 = "WinHttpSendRequest" ascii
        $s2_0 = "WinHttpReceiveResponse" ascii
    condition:
        atw_profile == "pe" and $s0_0 and $s1_0 and $s2_0
}

rule ATW_PE_crypto_material {
    meta:
        profile = "pe"
        level = "context"
        description = "Certificate-store and data-protection API names co-occur."
    strings:
        $s0_0 = "CertOpenStore" ascii
        $s0_1 = "CertOpenSystemStoreW" ascii
        $s1_0 = "CryptUnprotectData" ascii
    condition:
        atw_profile == "pe" and ($s0_0 or $s0_1) and $s1_0
}

rule ATW_PE_service_manager {
    meta:
        profile = "pe"
        level = "context"
        description = "Service-management function names appear. Installers also use them."
    strings:
        $s0_0 = "OpenSCManagerW" ascii
        $s0_1 = "OpenSCManagerA" ascii
        $s1_0 = "CreateServiceW" ascii
        $s1_1 = "CreateServiceA" ascii
    condition:
        atw_profile == "pe" and ($s0_0 or $s0_1) and ($s1_0 or $s1_1)
}

rule ATW_ELF_service_notify {
    meta:
        profile = "elf"
        level = "context"
        description = "ELF contains systemd service-readiness markers."
    strings:
        $s0_0 = "sd_notify" ascii
        $s1_0 = "READY=1" ascii
    condition:
        atw_profile == "elf" and $s0_0 and $s1_0
}

rule ATW_ELF_process_trace {
    meta:
        profile = "elf"
        level = "review"
        description = "Debugging and tracing-status strings appear. Debuggers and diagnostics are possible explanations."
    strings:
        $s0_0 = "ptrace" ascii
        $s1_0 = "TracerPid:" ascii
    condition:
        atw_profile == "elf" and $s0_0 and $s1_0
}

rule ATW_ELF_proc_memory {
    meta:
        profile = "elf"
        level = "review"
        description = "Process memory map and memory-read interface strings appear. Verify tool purpose."
    strings:
        $s0_0 = "/proc/" ascii
        $s1_0 = "/maps" ascii
        $s2_0 = "process_vm_readv" ascii
    condition:
        atw_profile == "elf" and $s0_0 and $s1_0 and $s2_0
}

rule ATW_ELF_listen {
    meta:
        profile = "elf"
        level = "context"
        description = "Network accept-interface strings appear. Determine the actual port from telemetry."
    strings:
        $s0_0 = "bind" ascii fullword
        $s1_0 = "listen" ascii fullword
        $s2_0 = "accept" ascii fullword
        $s2_1 = "accept4" ascii fullword
    condition:
        atw_profile == "elf" and $s0_0 and $s1_0 and ($s2_0 or $s2_1)
}

rule ATW_PDF_open_js {
    meta:
        profile = "pdf"
        level = "review"
        description = "PDF contains opening-action and JavaScript markers. Check object relationships."
    strings:
        $s0_0 = "/OpenAction" ascii
        $s1_0 = "/JavaScript" ascii
    condition:
        atw_profile == "pdf" and $s0_0 and $s1_0
}

rule ATW_PDF_launch_file {
    meta:
        profile = "pdf"
        level = "review"
        description = "Launch and file-specification markers appear. Review the PDF object tree."
    strings:
        $s0_0 = "/Launch" ascii
        $s1_0 = "/Filespec" ascii
    condition:
        atw_profile == "pdf" and $s0_0 and $s1_0
}

rule ATW_PDF_embedded_files {
    meta:
        profile = "pdf"
        level = "context"
        description = "PDF structural strings indicate possible attachments. Review attachment inventory separately."
    strings:
        $s0_0 = "/EmbeddedFile" ascii
        $s1_0 = "/Filespec" ascii
    condition:
        atw_profile == "pdf" and $s0_0 and $s1_0
}

rule ATW_PDF_form_submit {
    meta:
        profile = "pdf"
        level = "review"
        description = "Form and submission markers co-occur. Review the target address and form purpose."
    strings:
        $s0_0 = "/AcroForm" ascii
        $s1_0 = "/SubmitForm" ascii
    condition:
        atw_profile == "pdf" and $s0_0 and $s1_0
}

rule ATW_PS_download_launch {
    meta:
        profile = "ps"
        level = "review"
        description = "The text mentions retrieval and process launch. Check whether the commands are connected or occur in comments."
    strings:
        $s0_0 = "Invoke-WebRequest" ascii wide nocase
        $s0_1 = "DownloadFile" ascii wide nocase
        $s1_0 = "Start-Process" ascii wide nocase
    condition:
        atw_profile == "ps" and ($s0_0 or $s0_1) and $s1_0
}

rule ATW_PS_text_transform {
    meta:
        profile = "ps"
        level = "review"
        description = "Decoding and command-parsing strings appear. Review context."
    strings:
        $s0_0 = "FromBase64String" ascii wide nocase
        $s1_0 = "Invoke-Expression" ascii wide nocase
        $s1_1 = "ScriptBlock" ascii wide nocase
    condition:
        atw_profile == "ps" and $s0_0 and ($s1_0 or $s1_1)
}

rule ATW_PS_service_install {
    meta:
        profile = "ps"
        level = "review"
        description = "Service creation and start names appear. Check planned changes and ownership."
    strings:
        $s0_0 = "New-Service" ascii wide nocase
        $s1_0 = "Start-Service" ascii wide nocase
    condition:
        atw_profile == "ps" and $s0_0 and $s1_0
}

rule ATW_PS_inventory {
    meta:
        profile = "ps"
        level = "context"
        description = "The text mentions process and service enumeration. Routine inventory is possible."
    strings:
        $s0_0 = "Get-Process" ascii wide nocase
        $s1_0 = "Get-Service" ascii wide nocase
    condition:
        atw_profile == "ps" and $s0_0 and $s1_0
}

rule ATW_VBA_open_shell {
    meta:
        profile = "vba"
        level = "review"
        description = "The same VBA module contains document-opening and program-launch strings. Review their procedure scope."
    strings:
        $s0_0 = "Document_Open" ascii nocase
        $s0_1 = "AutoOpen" ascii nocase
        $s1_0 = "Shell" ascii nocase
    condition:
        atw_profile == "vba" and ($s0_0 or $s0_1) and $s1_0
}

rule ATW_VBA_http_stream {
    meta:
        profile = "vba"
        level = "review"
        description = "The VBA module contains HTTP client and stream strings. Review their usage and address."
    strings:
        $s0_0 = "XMLHTTP" ascii nocase
        $s1_0 = "ADODB.Stream" ascii nocase
    condition:
        atw_profile == "vba" and $s0_0 and $s1_0
}

rule ATW_VBA_file_output {
    meta:
        profile = "vba"
        level = "context"
        description = "VBA contains filesystem and text-file creation strings."
    strings:
        $s0_0 = "FileSystemObject" ascii nocase
        $s1_0 = "CreateTextFile" ascii nocase
    condition:
        atw_profile == "vba" and $s0_0 and $s1_0
}

rule ATW_RTF_embedded_object {
    meta:
        profile = "rtf"
        level = "review"
        description = "RTF contains object and embedded-data markers. Review the object separately."
    strings:
        $s0_0 = "\\object" ascii nocase
        $s1_0 = "\\objdata" ascii nocase
    condition:
        atw_profile == "rtf" and $s0_0 and $s1_0
}

rule ATW_RTF_linked_content {
    meta:
        profile = "rtf"
        level = "context"
        description = "An RTF field contains external-content inclusion markers. Check the link target."
    strings:
        $s0_0 = "\\fldinst" ascii nocase
        $s1_0 = "INCLUDETEXT" ascii nocase
        $s1_1 = "INCLUDEPICTURE" ascii nocase
    condition:
        atw_profile == "rtf" and $s0_0 and ($s1_0 or $s1_1)
}
