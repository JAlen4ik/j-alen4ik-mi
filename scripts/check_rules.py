"""Regression controls for trusted rules only. The inputs are token fragments, never programs."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from artifact_triage.worker.yara_scan import SOURCE, inventory, parse

# Positive token groups independently specified. For each group, remove one token at a time.
CASES = {
    "training_marker": ("other","ATW_SYNTHETIC_RECORD_V1"),
    "UPX_section_marker": ("pe","UPX0 UPX1"),
    "PE_service_dispatch": ("pe","StartServiceCtrlDispatcherW SetServiceStatus"),
    "PE_remote_memory": ("pe","WriteProcessMemory CreateRemoteThread"),
    "PE_process_snapshot": ("pe","OpenProcess MiniDumpWriteDump"),
    "PE_input_hooks": ("pe","SetWindowsHookExA GetAsyncKeyState"),
    "PE_http_client": ("pe","WinHttpOpenRequest WinHttpSendRequest WinHttpReceiveResponse"),
    "PE_crypto_material": ("pe","CertOpenStore CryptUnprotectData"),
    "PE_service_manager": ("pe","OpenSCManagerW CreateServiceW"),
    "ELF_service_notify": ("elf","sd_notify READY=1"),
    "ELF_process_trace": ("elf","ptrace TracerPid:"),
    "ELF_proc_memory": ("elf","/proc/ /maps process_vm_readv"),
    "ELF_listen": ("elf","bind listen accept4"),
    "PDF_open_js": ("pdf","/OpenAction /JavaScript"),
    "PDF_launch_file": ("pdf","/Launch /Filespec"),
    "PDF_embedded_files": ("pdf","/EmbeddedFile /Filespec"),
    "PDF_form_submit": ("pdf","/AcroForm /SubmitForm"),
    "PS_download_launch": ("ps","downloadFILE start-process"),
    "PS_text_transform": ("ps","FromBase64String ScriptBlock"),
    "PS_service_install": ("ps","New-Service Start-Service"),
    "PS_inventory": ("ps","Get-Process Get-Service"),
    "VBA_open_shell": ("vba","Document_Open Shell"),
    "VBA_http_stream": ("vba","XMLHTTP ADODB.Stream"),
    "VBA_file_output": ("vba","FileSystemObject CreateTextFile"),
    "RTF_embedded_object": ("rtf",r"\object \objdata"),
    "RTF_linked_content": ("rtf",r"\fldinst INCLUDETEXT"),
}


def run_cases():
    binary=shutil.which("yara")
    if not binary and Path("/opt/atw-tools/bin/yara").is_file():
        binary="/opt/atw-tools/bin/yara"
    if not binary:
        raise RuntimeError("YARA CLI not found.")
    spec,rules=inventory()
    if set(rules)!={"ATW_"+name for name in CASES}:
        raise RuntimeError("Test cases and ruleset differ.")
    passed={"positive":0,"negative":0,"other_profile":0}
    with tempfile.TemporaryDirectory() as directory:
        path=Path(directory)/"tokens.dat"
        def check(profile,words,wanted,group):
            data=("control\0"+"\0".join(words)+"\0").encode("utf-16le" if profile=="ps" else "ascii")
            path.write_bytes(data)
            result=subprocess.run([binary,"-f","-s","-a","8","-d","atw_profile="+profile,str(SOURCE),str(path)],
                text=True,capture_output=True,timeout=12)
            if result.returncode or result.stderr.strip():
                raise RuntimeError(result.stderr[:800])
            found=parse(result.stdout,path,set(rules))
            if set(found)!=wanted or any(loc["offset"]>=len(data) for locations in found.values() for loc in locations):
                raise RuntimeError(f"{profile} · {group} · expected {wanted}, got {found}")
            passed[group]+=1
        for name,(profile,tokens) in CASES.items():
            words=tokens.split()
            check(profile,words,{"ATW_"+name},"positive")
            for n in range(len(words)):
                check(profile,words[:n]+words[n+1:],set(),"negative")
            if profile!="other":
                check("other",words,set(),"other_profile")
    print(f"YARA {spec['version']} · {spec['count']} rules · {passed}",flush=True)
    return passed

if __name__=="__main__":
    run_cases()
