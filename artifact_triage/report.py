"""Deterministic local policy and evidence-linked reporting."""
import html
import json
import re

from .behavior import explain_behavior, source_attack

MAX_POLICY_BYTES = 8 * 1024 * 1024
MAX_POLICY_ROWS = 50_000

TITLES = {"identify":"Identification", "structure":"File structure", "strings":"Strings and artifacts",
          "yara":"YARA", "capa":"capa", "floss":"FLOSS","die":"Detect It Easy",
          "disasm":"Disassembly","ghidra":"Ghidra Headless","ai":"Local LLM"}
REASONS = {
    "known_bad":"SHA-256 matches a locally recorded malicious file.",
    "known_good":"SHA-256 matches a reviewed local reference file.",
    "conflict":"The local catalogue contains conflicting entries for this SHA-256.",
    "wx":"The static entry point is located in a writable and executable section.",
    "imports":"The import table contains WriteProcessMemory and CreateRemoteThread. Review the call sites.",
    "zip_mask":"The ZIP catalogue contains a document-style double extension ending in a program, script or shortcut.",
    "macro_open_shell":"The visible VBA source requests program execution in a procedure named Document_Open or AutoOpen. Check the execution conditions.",
    "trusted_review":"A reference hash matches but review signals are present. Check reference provenance and file purpose.",
    "unknown":"The available evidence is insufficient for classification.",
}
GUIDANCE = {
    "Malicious":"Follow the approved incident-response process if file presence is confirmed. Preserve context and original events.",
    "Suspicious":"Before changing the host, review execution and EDR context. Escalate confirmed activity to the responsible analyst.",
    "Likely Benign":"Verify file origin and version against the reference before closing the ticket.",
    "Inconclusive":"Request delivery and execution context. Escalate when an independent signal is available.",
}
STAT = {"ok":"done","partial":"partial","error":"error","skipped":"skipped","unavailable":"unavailable","pending":"pending","running":"running"}
PE_SIGNATURE = {
    "absent": "No embedded PE signature. Catalogue signatures require a separate check.",
    "invalid_directory": "Invalid embedded signature record.",
    "malformed_pkcs7": "Could not parse the signature container.",
    "pkcs7_container_unverified": "A signature container is present. File integrity and publisher trust still require verification.",
}


def validate_policy(policy):
    if not isinstance(policy,dict) or set(policy)-{"hashes","indicators"}:
        raise ValueError("Invalid policy sections")
    def field(value, limit):
        return isinstance(value,str) and 0 < len(value) <= limit and bool(value.strip()) and not any(ord(c)<32 for c in value)
    for section in ("hashes","indicators"):
        rows = policy.get(section, [])
        if not isinstance(rows,list) or len(rows)>MAX_POLICY_ROWS:
            raise ValueError("Invalid policy list or record limit")
        for row in rows:
            if not isinstance(row,dict):
                raise ValueError("Invalid policy record")
            if section == "hashes":
                if (set(row)!={"sha256","class","source"} or not field(row["sha256"],64)
                    or not re.fullmatch("[a-f0-9]{64}",row["sha256"])
                    or row["class"] not in ("known_good","known_bad")
                    or not field(row["source"],1000)):
                    raise ValueError("Invalid hash record")
            elif (set(row)!={"type","value","source"} or not field(row["type"],64)
                    or not field(row["value"],4096) or not field(row["source"],1000)):
                raise ValueError("Invalid indicator record")
    return policy


def collect(sample, stages, policy):
    ev = []
    def add(stage,kind,value,where,note=""):
        row = dict(id="E-%04d"%(len(ev)+1),stage=stage,kind=kind,value=value,where=where,note=note)
        ev.append(row)
    for k in ("md5","sha1","sha256"):
        add("intake",k,sample[k],"file bytes","Computed at intake.")
    for stage, entry in stages.items():
        if entry["status"] not in ("ok", "partial"):
            continue
        for item in entry.get("facts",[]):
            add(stage,item["kind"],item["value"],item["where"],item.get("note",""))
    for r in policy.get("hashes",[]):
        if r["sha256"] == sample["sha256"]:
            add("policy","hash_policy",r["class"],r["source"],sample["sha256"])
    return ev


def explain_checks(report, catalog_size=None):
    evidence = report["evidence"]
    stages = {stage["id"]: stage for stage in report["static_analysis"]}
    fmt = report["file"]["format"]
    rows = []

    def add(label, detail, records=()):
        rows.append({"label": label, "detail": detail, "evidence_ids": [item["id"] for item in records]})

    sha = [item for item in evidence if item["kind"] == "sha256" and item["stage"] == "intake"]
    matches = [item for item in evidence if item["kind"] == "hash_policy" and item["stage"] == "policy"]
    if len(matches) == 1:
        source = " ".join(matches[0]["where"].split())[:200]
        detail = f"Exact match. Record source — {source}."
    elif matches:
        detail = f"Exact matching records — {len(matches)}."
        if {item["value"] for item in matches} == {"known_good", "known_bad"}:
            detail += " Catalogue classifications conflict."
    elif catalog_size == 0:
        detail = "The catalogue is empty. An approved reference SHA-256 is needed."
    else:
        detail = "No exact catalogue matches in this analysis."
    add("SHA-256 comparison", detail, sha + matches)

    structure = stages.get("structure")
    if structure and fmt in ("PE", "ELF"):
        status = structure["status"]
        label = "Structure " + fmt
        if status in ("ok", "partial"):
            sections = [item for item in evidence if item["stage"] == "structure" and item["kind"] == "section"]
            exports = [item for item in evidence if item["stage"] == "structure" and item["kind"] == "export"]
            entry = [item for item in evidence if item["stage"] == "structure" and item["kind"] == "entry"]
            detail = f"Sections in the sample — {len(sections)}."
            if fmt == "PE":
                detail += f" Exports in the sample — {len(exports)}."
            if status == "partial":
                detail += " Coverage is partial."
            elif fmt == "PE" and report["verdict"]["rule"] == "unknown":
                detail += " The W+X entry and paired-import rules did not match."
            add(label, detail, entry[:1] + exports[:2])
        else:
            add(label, structure.get("message") or STAT.get(status, status))

    signatures = [item for item in evidence if item["stage"] == "structure" and item["kind"] == "signature"]
    if fmt == "PE" and signatures:
        add("PE signature", PE_SIGNATURE.get(signatures[0]["value"], "The embedded signature status requires review."),
            signatures[:1])

    for kind,label in (("zip_summary","ZIP catalogue"),("pdf_pages","PDF structure"),("source_coverage","PowerShell syntax")):
        items=[e for e in evidence if e["kind"]==kind]
        if not items:
            continue
        v=items[0]["value"]
        if kind=="source_coverage":
            detail=f"Recognized commands — {v['recognized']}. "+("Review of the text completed." if v["complete"] else "The entire text was not parsed.")
        elif kind=="zip_summary":
            detail=f"Catalogue names — {v['files']}. Active filename extensions — {v['active_names']}."
        else:
            detail=f"Pages — {v}. HTTP(S) annotation targets in the sample — "+str(sum(e["kind"]=="pdf_link" for e in evidence))+"."
        add(label,detail,items[:1])
    yara = stages.get("yara")
    if yara:
        if yara["status"] == "ok":
            hits = [item for item in evidence if item["stage"] == "yara" and item["kind"] == "yara_match"]
            add("YARA", yara.get("message") or f"Matches in local ruleset — {len(hits)}.", hits[:3])
        else:
            add("YARA", yara.get("message") or STAT.get(yara["status"], yara["status"]))
    return rows


def build(analysis_id, sample, ev, stages, ai, policy):
    def of(kind):
        return [e for e in ev if e["kind"]==kind]
    def finding(e):
        return {"value":e["value"],"evidence_ids":[e["id"]],"location":e["where"]}
    hashes = [e for e in of("hash_policy") if e["stage"] == "policy"]
    states = {e["value"] for e in hashes}
    fmt = next((e["value"] for e in of("format") if e["stage"]=="identify"),"Unknown")
    def credible(kind,stage):
        if stages.get(stage,{}).get("status") not in {"ok","partial"}:
            return []
        return [e for e in of(kind) if e["stage"]==stage]
    imports = {str(e["value"]).lower():e for e in credible("import","structure")}
    entries = credible("entry_in_wx","structure")
    masked = credible("zip_mask","identify")
    findings=[]
    def signal(code,proof):
        findings.append({"rule":code,"reason":REASONS[code],"evidence_ids":[e["id"] for e in proof]})
    pe_evidence = fmt=="PE"
    if pe_evidence and entries:
        signal("wx",entries[:1]+[e for e in credible("wx_section","structure") if e["value"]==entries[0]["value"]][:1])
    if pe_evidence and {"writeprocessmemory","createremotethread"} <= imports.keys():
        signal("imports",[imports[k] for k in ("writeprocessmemory","createremotethread")])
    if fmt=="ZIP" and masked:
        signal("zip_mask",masked[:3])
    if fmt in ("Word DOCX","Word DOCM"):
        declarations={}
        for e in credible("source_statement","structure"):
            v=e["value"]
            key=(e["where"].partition(" · line ")[0],v.get("module",""),str(v.get("procedure","")).lower())
            if not key[1] or key[2] not in ("document_open","autoopen"):
                continue
            if v.get("operation")=="vba_procedure":
                declarations[key]=e
            elif v.get("operation")=="vba_shell" and key in declarations and str(v.get("argument","")).strip():
                signal("macro_open_shell",[declarations[key],e])
                break
    chosen = [e["id"] for e in hashes]
    if len(states)>1:
        verdict,rule = "Inconclusive","conflict"
    elif "known_bad" in states:
        verdict,rule = "Malicious","known_bad"
    elif "known_good" in states and findings:
        verdict,rule = "Inconclusive","trusted_review"
        chosen.extend(findings[0]["evidence_ids"])
    elif "known_good" in states:
        verdict,rule = "Likely Benign","known_good"
    elif findings:
        verdict,rule,chosen = "Suspicious",findings[0]["rule"],list(findings[0]["evidence_ids"])
    else:
        verdict,rule,chosen = "Inconclusive","unknown",[]
    if hashes:
        chosen = [of("sha256")[0]["id"],*chosen]
    indicators = []
    indicator_policy = {(r["type"],r["value"]):r["source"] for r in policy.get("indicators",[])}
    for e in ev:
        if e["kind"].startswith("artifact:"):
            typ = e["kind"].split(":")[1]
            source = indicator_policy.get((typ,e["value"]))
            level = "confirmed_by_local_intel" if source else ("candidate" if typ in ("url","domain","ip","registry","hash") else "observed_string")
            if not source and typ in ("ip","url","domain") and e["stage"]=="strings":
                if fmt in ("PDF","OLE","RTF") or (fmt in ("PE","ELF","PowerShell") and (
                        typ=="ip" or not e.get("note","").startswith("Isolated string") or
                        (typ=="domain" and len(str(e["value"]).split(".")[0])<2))):
                    level="observed_string"
            indicators.append({"type":typ,**finding(e),"level":level,"intel_source":source})
    for e in of("document_link")+of("pdf_link"):
        if e["stage"] == "structure":
            source = indicator_policy.get(("url", e["value"]))
            indicators.append({"type": "url", **finding(e), "level": "confirmed_by_local_intel" if source else "candidate",
                               "intel_source": source})
    indicators.sort(key=lambda i:{"confirmed_by_local_intel":0,"candidate":1,"observed_string":2}.get(i["level"],3))
    if rule=="known_bad":
        indicators.insert(0,{"type":"sha256","value":sample["sha256"],"location":"file bytes","evidence_ids":chosen,
                             "level":"confirmed_by_local_intel","intel_source":hashes[0]["where"]})
    st = [{k:v for k,v in row.items() if k in ("status","message","elapsed_ms","worker_started")} | {"id":key,"name":TITLES[key]}
          for key,row in stages.items()]
    st.append({"id":"ai","name":TITLES["ai"],"status":ai["status"],"message":ai["message"],"elapsed_ms":ai.get("elapsed_ms",0)})
    counts = sum(s["status"]=="ok" for s in st)
    caps = [dict(**finding(e),kind=e["kind"],explanation=e["note"]) for e in ev if e["kind"] in ("capability","packing_hint","wx_section","entry_in_wx","yara_match")]
    functions = [dict(**finding(e),kind=e["kind"]) for e in ev if e["kind"] in ("assembly_function","decompiled_function")]
    attack = [dict(**finding(e),basis="static_rule_match") for e in of("attack")]
    limitations = ["Static analysis. File execution, network connections, registry changes and host impact were not observed.",
                   "Files and strings can include misleading clues. Pseudocode depends on the decompiler and available symbols."]
    if fmt in ("ZIP","Archive"):
        limitations.append("Attachment contents were not inspected.")
    if fmt=="PE":
        limitations.append("Authenticode container inspection is available. Full trust validation was not performed.")
    limitations += [s["name"]+" — "+(s["message"] or STAT[s["status"]]) for s in st if s["status"] in ("partial","unavailable","error")]
    scan=stages.get("yara",{})
    raw=scan.get("raw",{})
    scan_summary={"status":scan.get("status","skipped"),"message":scan.get("message",""),
                  "ruleset":raw.get("ruleset"),"applicable":raw.get("applicable"),"targets":raw.get("scanned"),
                  "hits":[{"rule":e["value"],"description":e["note"],"where":e["where"],"evidence_ids":[e["id"]]}
                          for e in credible("yara_match","yara")]}
    report = {"schema_version":"1.2","yara":scan_summary,"findings":findings,"analysis_id":analysis_id,"file":{**sample,"format":fmt},
            "executive_summary":f"{sample['name']} · {fmt}. {REASONS[rule]} Completed stages — {counts} of {len(st)}.",
            "verdict":{"label":verdict,"rule":rule,"reason":REASONS[rule],"evidence_ids":chosen},
            "capabilities":caps,"static_analysis":st,"reverse_engineering":{"functions":functions,
                "decompiled":len(of("decompiled_function")),"disassembled":len(of("assembly_function"))},
            "indicators":indicators,"attack":attack,"ai":{k:v for k,v in ai.items() if k!="raw"},
            "potential_impact":"Infrastructure impact has not been established from this file.",
            "investigation":["Check SHA-256 against EDR and available SIEM events. Correlate host, user and arrival time.",
                "For an email origin, correlate Message-ID, recipients and attachment-opening events.",
                "Correlate string artifacts with DNS, proxy or EDR telemetry for the incident period and confirm process attribution."],
            "response":[GUIDANCE[verdict]],"limitations":limitations,"evidence":ev,
            "raw_artifacts":{s["id"]:f"/api/analyses/{analysis_id}/raw/{s['id']}" for s in st},
            "provenance":{"verdict_engine":"local-policy-v2","ai_role":"analyst_review_only","dynamic_execution":False}}
    report["verdict"]["checks"] = explain_checks(report, len(policy.get("hashes", [])))
    report["behavior"] = explain_behavior(report)
    if scan_summary["ruleset"]:
        report["provenance"]["yara_sha256"]=scan_summary["ruleset"]["sha256"]
    for evidence in findings:
        if evidence["rule"] != rule:
            report["verdict"]["checks"].append({"label":"Additional basis", "detail":evidence["reason"],"evidence_ids":evidence["evidence_ids"]})
    report["attack"].extend(source_attack(report))
    return report


def mdtext(x):
    # Neutralize Markdown/HTML from untrusted names, evidence, rules and model output.
    safe = html.escape(str(x),quote=False)
    return re.sub(r'([\\\x60*_\[\]{}()#!|~+=.:/\-])',r'\\\1',safe).replace("\n"," ").replace("\r"," ")


def markdown(r):
    def value(v):
        return mdtext(json.dumps(v,ensure_ascii=False) if isinstance(v,(dict,list)) else v)
    lines = ["# J_Alen4ik MI — Artifact Triage Workbench", "", "## 1. Summary",value(r["executive_summary"]),"","## 2. File"]
    for k,title in (("name","Name"),("format","Format"),("size","Size, bytes"),("sha256","SHA-256"),("sha1","SHA-1"),("md5","MD5")):
        lines.append(f"- {title} — {value(r['file'][k])}")
    behavior = r.get("behavior")
    if behavior:
        lines.append("")
        lines.append("**What file content establishes**")
        for item in [behavior["identity"], *behavior.get("purpose",[]), *behavior["observations"], behavior["basis"]]:
            lines.append("- " + (mdtext(item["source"])+" · " if item.get("source") else "") + mdtext(item["text"]) + " " + ", ".join(item["evidence_ids"]))
        lines += ["- " + mdtext(item) for item in behavior["limits"]]
    verdict = r["verdict"]
    lines += ["","## 3. Verdict",f"**{verdict['label']}** — {value(verdict['reason'])} {' '.join(verdict['evidence_ids'])}"]
    for check in verdict.get("checks", []):
        refs = ", ".join(check["evidence_ids"])
        lines.append(f"- {mdtext(check['label'])} — {mdtext(check['detail'])}" + (f" · {refs}" if refs else ""))
    scan = r.get("yara") or {}
    if scan.get("ruleset"):
        rs=scan["ruleset"]
        lines.append(f"- YARA · {rs['version']} · SHA-256 {rs['sha256']}")
    def block(title,items):
        lines.extend(["","## "+title])
        lines.extend("- "+i for i in (items or ["No data in this analysis."]))
    block("4. Observed capabilities",[value(x["value"])+" — "+value(x["explanation"])+" · "+", ".join(x["evidence_ids"]) for x in r["capabilities"]])
    block("5. Static analysis",[s["name"]+" — "+STAT[s["status"]]+(" · "+value(s["message"]) if s["message"] else "") for s in r["static_analysis"]])
    reinfo = r["reverse_engineering"]
    block("6. Reverse Engineering",[f"Ghidra functions — {reinfo['decompiled']}, objdump functions — {reinfo['disassembled']}."])
    function_lines = []
    for row in reinfo["functions"]:
        f = row["value"]
        calls = ", ".join(f.get("calls",[])) or "none in sample"
        source = "Ghidra" if row["kind"]=="decompiled_function" else "objdump"
        function_lines.append(value(f["name"])+" @ "+value(f["address"])+" · "+source+". Direct calls — "+value(calls)+". "+", ".join(row["evidence_ids"]))
        if "eax_before_return" in f:
            result = f["eax_before_return"]
            function_lines.append("EAX value immediately before ret — "+value(result["value"])+" · "+
                                  value(result["mov_address"])+" → "+value(result["ret_address"])+" · "+", ".join(row["evidence_ids"]))
    block("7. Selected functions and interpretations",function_lines+
          ["Model hypothesis, requires review · "+value(c["analyst_note"])+" · "+", ".join(c["evidence_ids"]) +
           "".join(" · "+value(q["evidence_id"])+" «"+value(q["quote"])+"»" for q in c.get("support",[]))
           for c in r["ai"]["claims"]])
    block("8. Indicators",[value(i["type"])+" · "+value(i["value"])+" · "+value(i["level"])+" · "+value(i["location"])+" · "+", ".join(i["evidence_ids"])+(("/ "+value(i["intel_source"])) if i["intel_source"] else "") for i in r["indicators"]])
    block("9. MITRE ATT&CK",[value(x["value"])+" · "+", ".join(x["evidence_ids"]) for x in r["attack"]])
    block("10. Potential impact",[value(r["potential_impact"])])
    block("11. Investigation",[value(v) for v in [*r.get("behavior", {}).get("followup", []), *r["investigation"]]])
    block("12. Response",[value(v) for v in r["response"]])
    block("13. Limitations",[value(v) for v in r["limitations"]])
    available = [s["id"] for s in r["static_analysis"] if s["status"] in ("ok","partial","error")]
    block("14. Technical evidence",[e["id"]+" · "+e["stage"]+" / "+value(e["kind"])+" · "+value(e["where"])+" · "+value(e["value"]) for e in r["evidence"]])
    if available:
        lines += ["", "Original outputs are available in the full JSON and at /api/analyses/"+r["analysis_id"]+"/raw/{stage}.",
                  "Stage names — "+", ".join(available)+"."]
    return "\n".join(lines)+"\n"
