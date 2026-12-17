"use strict";
const $ = (s, p=document) => p.querySelector(s);
const main = $("#main");
const paths = {
  grid:"M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
  upload:"M12 16V3m-5 5 5-5 5 5 M4 14v6h16v-6",
  queue:"M4 5h15 M4 11h12 M4 17h9 M18 15l4 3-4 3z",
  history:"M4 9a8 8 0 1 1-1 6 M3 4v6h6 M12 7v5l4 3",
  settings:"M4 6h8m4 0h4 M4 12h3m5 0h8 M4 18h10m4 0h2 M13 4v4 M9 10v4 M16 16v4",
  file:"M6 2h8l5 5v15H6z M14 2v6h5", check:"m4 12 5 5L20 6",
  alert:"m12 3 10 17H2z M12 9v4 M12 16v1",
  arrow:"M5 12h14m-6-6 6 6-6 6", clock:"M12 3a9 9 0 1 1 0 18 9 9 0 1 1 0-18 M12 6v6l4 2"
};
function icon(k){
  const ns="http://www.w3.org/2000/svg", s=document.createElementNS(ns,"svg"), p=document.createElementNS(ns,"path");
  s.setAttribute("viewBox","0 0 24 24"); s.setAttribute("class","ico"); s.setAttribute("aria-hidden","true");
  p.setAttribute("d",paths[k]||paths.file); s.append(p); return s;
}
for(const node of document.querySelectorAll("[data-icon]")) node.append(icon(node.dataset.icon));
function h(tag, attrs={}, ...children){
  const el=document.createElement(tag);
  for(const [k,v] of Object.entries(attrs)){
    if(v===null || v===undefined) continue;
    if(k==="class") el.className=v;
    else if(k.startsWith("on")) el.addEventListener(k.slice(2),v);
    else el.setAttribute(k,String(v));
  }
  for(const ch of children.flat(Infinity)) if(ch!==null && ch!==undefined) el.append(ch instanceof Node?ch:document.createTextNode(String(ch)));
  return el;
}
const a=(txt,href,cls="")=>h("a",{href,class:cls},txt);
const b=(txt,fn,cls="btn")=>h("button",{type:"button",class:cls,onclick:fn},txt);
const caseUrl=(id,tab="overview",ev="")=>"#case/"+id+"/"+tab+(ev?"/"+ev:"");
const panel=(title,body,action=null,pad=true)=>h("section",{class:"panel"},h("div",{class:"panelhead"},h("h2",{},title),action),pad?h("div",{class:"panelbody"},body):body);
const heading=(title,description="",act=null)=>h("div",{class:"heading"},h("div",{},h("h1",{},title),description?h("p",{},description):null),act);
const bytes=n=>n<1024?n+" B":(n<1048576?(n/1024).toFixed(1)+" KiB":(n/1048576).toFixed(1)+" MiB");
const when=t=>t?new Date(t).toLocaleString("en-GB",{day:"2-digit",month:"2-digit",hour:"2-digit",minute:"2-digit"}):"—";
const show=v=>typeof v==="object"?JSON.stringify(v,null,2):String(v??"—");
const verdictNames = {
  Malicious: "Malicious",
  Suspicious: "Suspicious",
  "Likely Benign": "Likely benign",
  Inconclusive: "Inconclusive"
};
const labels={done:"Completed",queued:"Queued",running:"Running",failed:"Failed",ok:"Done",pending:"Pending",error:"Error",unavailable:"Unavailable",skipped:"Skipped",partial:"Partial",
  ...verdictNames,candidate:"Candidate",confirmed_by_local_intel:"Matched local intelligence",observed_string:"Observed string"};
const colors={done:"good",ok:"good","Likely Benign":"good",running:"busy",queued:"busy",Malicious:"danger",failed:"danger",error:"danger",Suspicious:"warning",partial:"warning",confirmed_by_local_intel:"danger"};
const badge=s=>h("span",{class:"badge "+(colors[s]||""),title:verdictNames[s]?s:null},labels[s]||s||"—");
const meta=arr=>h("dl",{class:"meta"},arr.map(([k,v])=>[h("dt",{},k),h("dd",{},v)]));
const empty=(title,desc="",act=null)=>h("div",{class:"empty"},h("strong",{},title),desc? h("span",{},desc):null,act?h("div",{},act):null);
const list=arr=>h("ul",{},arr.map(x=>h("li",{},x)));
function table(headers,rows){
  return h("div",{class:"tablebox"},h("table",{},h("thead",{},h("tr",{},headers.map(x=>h("th",{scope:"col"},x)))),
    h("tbody",{},rows.map(row=>h("tr",{},row.map(c=>h("td",{},c)))))));
}
function btnLink(txt,url,key=""){return h("a",{class:"btn primary",href:url},key?icon(key):null,txt);}
let toastTimer;
function toast(msg){$("#toast").textContent=msg;clearTimeout(toastTimer);toastTimer=setTimeout(()=>$("#toast").textContent="",3500);}
async function api(route,opts={}){
  const res=await fetch("/api/"+route,opts);
  if(!res.ok){const err=await res.json().catch(()=>({}));throw Error(err.detail||"HTTP "+res.status);}
  return res.json();
}
let settings, rev=0, refresh;
const names={dashboard:"Overview",submit:"Submit file",queue:"Queue",history:"History",settings:"Settings",case:"Analysis"};
const tabs={overview:"Summary",static:"Static analysis",reverse:"Functions",ai:"Model hypotheses",ioc:"Indicators",attack:"MITRE ATT&CK",evidence:"Evidence"};
function jobsTable(rows){
  if(!rows.length) return empty("No analyses yet","Your first submission will appear here.",btnLink("Submit file","#submit","upload"));
  return table(["File","Status","Verdict","Created"],rows.map(r=>[
    h("div",{},a(r.name,caseUrl(r.id),"item"),h("small",{class:"filemeta"},r.sha256.slice(0,12)+"… · "+bytes(r.size))),
    badge(r.status),r.verdict?badge(r.verdict):"—",h("span",{class:"mono"},when(r.created))]));
}
function overview(rows){
  const metrics=[["Analyses",rows.length,"file"],["Queued",rows.filter(r=>r.status==="queued"||r.status==="running").length,"queue"],
    ["Suspicious and malicious",rows.filter(r=>["Malicious","Suspicious"].includes(r.verdict)).length,"alert"],["Completed",rows.filter(r=>r.status==="done").length,"check"]];
  const summary={}; for(const r of rows) if(r.verdict) summary[r.verdict]=(summary[r.verdict]||0)+1;
  return [heading("Analysis overview","SOC analysis workspace",btnLink("Submit file","#submit","upload")),
    h("div",{class:"metrics"},metrics.map(([k,v,i])=>h("div",{class:"metric"},h("span",{},k),h("i",{},icon(i)),h("strong",{},v)))),
    h("div",{class:"columns"},panel("Recent analyses",jobsTable(rows.slice(0,8)),a("All history","#history"),false),
      h("div",{},panel("Verdict distribution",h("ul",{class:"rows"},Object.keys(verdictNames).map(k=>h("li",{},badge(k),h("strong",{},summary[k]||0))))),
        panel("Analysis environment",meta([["Isolation",badge(settings.sandbox.status)],["Profile",settings.sandbox.raw?.isolation_profile||"unknown"],["LLM",settings.model||"Disabled"],["Execution","One file at a time"]]),a("Settings","#settings"))))];
}
function history(rows,isQueue){
  const filtered=isQueue?rows.filter(r=>r.status==="queued"||r.status==="running"):rows;
  const out=h("div",{}), search=h("input",{type:"search",placeholder:"Filename or SHA-256","aria-label":"Search by filename or SHA-256"});
  const field=h("select",{"aria-label":"Verdict"},h("option",{value:""},"All verdicts"),
    Object.entries(verdictNames).map(([value,label])=>h("option",{value},label)));
  function apply(){
    const s=search.value.toLowerCase();
    const data=filtered.filter(r=>(r.name.toLowerCase().includes(s)||r.sha256.includes(s))&&(field.selectedIndex===0||r.verdict===field.value));
    out.replaceChildren(data.length?jobsTable(data):empty(isQueue?"Queue is empty":(rows.length?"No matches":"History is empty"),
      isQueue?"Active and waiting analyses appear here.":"",!rows.length&&!isQueue?btnLink("Submit file","#submit"):null));
  }
  search.addEventListener("input",apply);field.addEventListener("change",apply);apply();
  return [heading(isQueue?"Analysis queue":"Analysis history",isQueue?"Updates automatically during processing.":"",btnLink("Submit file","#submit","upload")),
    isQueue?null:h("div",{class:"bar"},search,field),panel(isQueue?"Active jobs":"Analyses",out,null,false)];
}
function submit(){
  let file=null, busy=false;
  const input=h("input",{type:"file",id:"pick",class:"sr"}), title=h("strong",{},"Drop a file here"), info=h("span",{class:"muted"},"One file up to "+bytes(settings.max_bytes)),
    select=h("label",{class:"btn",for:"pick"},"Choose file"), drop=h("div",{class:"drop"},h("i",{},icon("upload")),title,info,input,select);
  const submitBtn=h("button",{type:"submit",class:"btn primary",disabled:"disabled"},"Start analysis"), msg=h("div",{"aria-live":"polite"});
  function choose(f){if(busy || !f)return; file=f; title.textContent=f.name;info.textContent=bytes(f.size);const invalid=f.size>settings.max_bytes||!f.size;
    submitBtn.disabled=invalid||settings.sandbox.status!=="ok";msg.replaceChildren(...(invalid?[h("p",{class:"error"},"File size is outside the allowed range.")]:[]));}
  input.addEventListener("change",()=>choose(input.files[0]));for(const t of ["dragenter","dragover"]){drop.addEventListener(t,e=>{e.preventDefault();drop.classList.add("over");});}
  drop.addEventListener("dragleave",()=>drop.classList.remove("over"));drop.addEventListener("drop",e=>{e.preventDefault();drop.classList.remove("over");choose(e.dataTransfer.files[0]);});
  const form=h("form",{id:"upload-form",onsubmit:async e=>{e.preventDefault();if(!file||busy)return;busy=true;submitBtn.disabled=true;submitBtn.textContent="Uploading…";
    try{const r=await api("samples",{method:"POST",headers:{"Content-Type":"application/octet-stream","X-Sample-Name":encodeURIComponent(file.name),"X-ATW-Request":"1"},body:file});
      toast(r.duplicate?"A compatible analysis already exists.":"File added to the queue.");location.hash=caseUrl(r.id);}
    catch(err){msg.replaceChildren(h("p",{class:"error"},err.message));}finally{busy=false;submitBtn.textContent="Start analysis";submitBtn.disabled=false;}}},drop,msg,h("div",{class:"actions"},submitBtn));
  return [heading("Submit file","Start an analysis in the local environment."),h("div",{class:"columns"},panel("Sample",form),
    panel("Processing settings",meta([["Mode","Static"],["Archives","ZIP · names only, without extraction"],["Duplicates","SHA-256 and analysis profile"],["Model",settings.model||"Disabled"]]))),
    settings.sandbox.status!=="ok"?h("p",{class:"error"},settings.sandbox.message):null];
}
function stepList(stages){
  return h("ol",{class:"steps"},stages.map(s=>h("li",{},h("div",{class:"step"},h("strong",{},settings.stage_names[s.id]||s.id),badge(s.status)),
    s.message?h("small",{},s.message):null,s.elapsed_ms?h("small",{class:"mono"},s.elapsed_ms+" ms"):null)));
}
const refs=(id,ids)=>h("span",{class:"refs"},(ids||[]).map(e=>a(e,caseUrl(id,"evidence",e),"ref")));

const evidenceLabels = {
  sha256: "File SHA-256",
  sha1: "File SHA-1",
  md5: "File MD5",
  hash_policy: "Local catalogue record",
  format: "Format identification",
  pe_version: "Windows version resource", pe_type: "Component type", elf_type: "ELF type",
  elf_library: "ELF dependency", import_library: "PE dependency",
  source_help: "Author comment", source_token: "Text occurrence",
  pdf_link: "PDF link target", pdf_excerpt: "PDF page text", pdf_pages: "Page count",
  zip_summary: "ZIP catalogue", zip_mask: "Double extension", zip_path: "Unusual path", zip_active: "Attachment name",
  usage_text: "Help string",
  source_statement: "Source statement",
  source_coverage: "Command parsing coverage",
  office_document: "Word format details",
  document_text: "Word text excerpt",
  document_link: "Hyperlink in main document",
  vba_link: "Word VBA relationship",
  vba_module: "VBA source module",
  wx_section: "Write and execute permissions",
  entry_in_wx: "Entry point",
  import: "Imported function",
  export: "Exported function",
  entry: "Entry point",
  signature: "Signature details",
  yara_match: "YARA match",
  "artifact:domain": "Domain in file",
  "artifact:url": "URL in file",
  "artifact:ip": "IP address in file",
  assembly_function: "Function instructions",
  decompiled_function: "Function pseudocode",
  attack: "ATT&CK rule mapping"
};

const indicatorLabels = {
  domain: "Domain", url: "URL", ip: "IP address", filename: "Filename",
  process_name: "Process name in strings", hash: "Hash", sha256: "SHA-256",
  registry: "Registry path", path: "Path"
};
const networkLogs = { domain: "DNS or proxy", url: "proxy", ip: "firewall or proxy" };

const socGuidance = {
  wx: {
    finding: "The entry code section is marked writable and executable.",
    meaning: "These permissions allow code in the same memory region to be modified and executed. Review the process behavior.",
    next: "If the file ran, review the process tree and EDR alerts from that period."
  },
  imports: {
    finding: "The file imports Windows functions for writing to another process and creating a thread in it.",
    meaning: "Analysis established that these functions appear in imports. Their use requires telemetry.",
    next: "If execution occurred, review EDR process-access and thread-creation events."
  },
  known_bad: {
    finding: "SHA-256 matches a malicious-file record in the local catalogue.",
    meaning: "The match identifies the file. Delivery, execution and EDR events establish affected hosts.",
    next: "Review EDR detections and quarantine. If execution is confirmed, escalate the host, time and events to the responsible analyst."
  },
  known_good: {
    finding: "SHA-256 matches a reviewed reference in the local catalogue.",
    meaning: "The file matches a reference by hash. Assess the alert using its origin and execution context.",
    next: "Compare origin, file path and command line with the expected behavior on this host."
  },
  conflict: {
    finding: "The same SHA-256 has conflicting entries in the local catalogue.",
    meaning: "Hash classification remains inconclusive until the catalogue records are reconciled.",
    next: "Review the sources of the catalogue records and share the discrepancy and hash with the owner."
  },
  unknown: {
    finding: "The available static evidence is insufficient for classification.",
    meaning: "The alert decision depends on file origin and host events.",
    next: "Determine how the file arrived. For attachments, check recipient and delivery time in mail logs."
  }
};

function socReview(report) {
  const verdict = report.verdict;
  const records = new Map(report.evidence.map(item => [item.id, item]));
  const sources = (report.behavior?.basis.evidence_ids || verdict.evidence_ids || []).map(id => records.get(id)).filter(Boolean);
  const guidance = Object.hasOwn(socGuidance, verdict.rule) ? socGuidance[verdict.rule] : {
    finding: verdict.reason,
    meaning: "Evaluate the findings together with host events.",
    next: report.response?.[0]
  };
  const section = sources.find(item => item.kind === "entry_in_wx")?.value;
  const archive = ["ZIP", "Archive"].includes(report.file.format);
  const finding = verdict.rule === "wx" && section
    ? "The file identifies section " + section + " as its entry point. The section is marked writable and executable."
    : guidance.finding;
  const meaning = archive ? "The outer archive was examined. Its contents need separate analysis." : guidance.meaning;
  let contentCheck = null;
  if (report.file.format === "PDF") {
    contentCheck = "Review page text and link targets in an isolated PDF analyzer. Search logs for addresses supported by document content.";
  } else if (archive) {
    contentCheck = "Review container contents in an isolated analyzer. Use addresses established from inspected attachments.";
  }
  if (report.file.format === "PDF" && report.evidence.some(e => e.kind==="pdf_pages")) {
    contentCheck = "Review PDF attachments and active elements separately. Compare page text with annotation targets.";
  }
  // Unstructured or ambiguous strings are retained on the indicator tab.
  const network = contentCheck || ["PowerShell","OLE"].includes(report.file.format) ? [] : report.indicators.filter(item => Object.hasOwn(networkLogs, item.type) && item.level!=="observed_string");
  const indicator = network.find(item => item.level === "confirmed_by_local_intel") || network[0];
  const extra = report.behavior?.followup || [];
  const tailored = extra.length && (["PowerShell","Word DOCX","Word DOCM"].includes(report.file.format) ||
    (verdict.rule==="unknown" && ["PE","ELF"].includes(report.file.format)));
  const checks = [
    "Search for SHA-256 in EDR or SIEM. Establish the host and time of appearance or execution.",
    ...extra,
    tailored ? null : verdict.rule === "unknown" && report.file.format === "PE"
      ? "Compare SHA-256 with an approved software reference. If executed, review path, command and parent process in EDR."
      : guidance.next,
    contentCheck,
    indicator && !report.file.format.startsWith("Word ") ? (report.schema_version==="1.2" && indicator.level==="candidate" && ["PE","ELF"].includes(report.file.format)
      ? "The file contains the string «" + indicator.value + "». Its relationship to a process is unknown. Check where the program uses it before searching logs."
      : "Search for " + indicator.value + " in " + networkLogs[indicator.type]
      + " logs for the same period. Correlate host and process using EDR.") : null
  ].filter(Boolean);
  return { finding, meaning, records, sources, indicator, checks };
}

function copyControl(label, value, confirmation, rows, style = "btn") {
  const fallback = h("textarea", {
    class: "copy-fallback", hidden: "", readonly: "", "aria-label": label, rows
  });
  fallback.value = value;
  const button = b(label, async () => {
    try {
      await navigator.clipboard.writeText(value);
      fallback.hidden = true;
      toast(confirmation);
    } catch {
      fallback.hidden = false;
      fallback.focus();
      fallback.select();
      toast("Text selected. Press Ctrl+C.");
    }
  }, style);
  return { button, fallback };
}

function summaryPanel(report) {
  const id = report.analysis_id;
  const { finding, meaning, records, sources, indicator, checks } = socReview(report);
  const performed = report.verdict.checks || [];
  const behavior = report.behavior;
  const purpose = behavior?.purpose || [];
  const observations = behavior ? [behavior.identity, ...purpose, ...behavior.observations] : [];
  const reason = behavior?.basis.text || finding;
  const sourceIds = [...new Set([...sources.map(item => item.id), ...performed.flatMap(item => item.evidence_ids),
    ...observations.flatMap(item => item.evidence_ids),
    ...(indicator?.evidence_ids || [])])];
  const ticket = [
    "File — " + report.file.name,
    "SHA-256 — " + report.file.sha256,
    "ATW verdict — " + (verdictNames[report.verdict.label] || report.verdict.label),
    "",
    ...observations.map(item => (item.source ? item.source+" · " : "") + item.text),
    reason,
    ...(behavior ? behavior.limits : [meaning]),
    ...(performed.length ? ["", "Checks performed", ...performed.map(item => item.label + " — " + item.detail)] : []),
    "",
    "What to verify in logs",
    ...checks.map((check, index) => (index + 1) + ". " + check),
    "",
    "ATW analysis — " + id,
    ...(sourceIds.length ? ["Evidence — " + sourceIds.join(", ")] : [])
  ].join("\n");
  const copy = copyControl("Copy to case notes", ticket, "Summary copied", 10, "btn primary");
  const sourceLink = item => h("a", {href: caseUrl(id, "evidence", item.id), title: "Record " + item.id},
    item.kind === "export" ? String(item.value).slice(0, 80) : (evidenceLabels[item.kind] || item.kind));
  const sourceLinks = sources.length ? h("div", {class: "source-links"}, sources.map(sourceLink)) : null;
  const indicatorLink = indicator?.evidence_ids?.[0] ?
    a("Address source", caseUrl(id, "evidence", indicator.evidence_ids[0])) : null;
  const performedChecks = performed.length ? h("details", {
    open: report.verdict.label === "Inconclusive" ? "" : null
  }, h("summary", {}, "Checks performed"),
    list(performed.map(item => h("div", {}, h("strong", {}, item.label), " — ", item.detail,
      h("span", {class: "source-links"}, item.evidence_ids.map(key => records.get(key)).filter(Boolean).map(sourceLink)))))
  ) : null;
  const narrative = behavior ? h("div", {class:"case-narrative"},
    h("h3", {}, "File identity and possible behavior"),
    h("p", {}, behavior.identity.text),
    purpose.length ? h("div",{class:"case-purpose"},purpose.map(item =>
      h("div",{class:"purpose-row"},h("strong",{},item.source),
        h("div",{}, item.text, " ", (item.evidence_ids||[]).map(key=>{
          const rec=records.get(key);
          const label=rec?.kind==="import" ? String(rec.value).slice(0,55) : (evidenceLabels[rec?.kind]||key);
          return rec ? a(label,caseUrl(id,"evidence",key),"source-ref") : null;
        }))))) : null,
    behavior.observations.length ? h("ul", {}, behavior.observations.map(item =>
      h("li", {}, item.text, " ", (item.evidence_ids || []).map(key => {
        const record = records.get(key);
        return record ? a(record.where || evidenceLabels[record.kind] || key, caseUrl(id,"evidence", key), "source-ref") : null;
      })))) : null,
    ) : null;
  return panel("SOC summary", [
    h("div", {class: "soc-grid"},
      h("div", {class: "soc-findings"},
        h("div", {class: "verdict"}, badge(report.verdict.label), h("span", {class: "muted"}, "Static analysis")),
        narrative,
        h("h3", {}, "Verdict rationale"), h("p", {}, reason),
        (!behavior || ["wx","imports"].includes(report.verdict.rule)) ? h("p", {}, meaning) : null, sourceLinks,
        behavior ? h("div", {}, h("h3", {}, "Limits of the findings"), behavior.limits.map(item => h("p", {}, item))) : null),
      h("div", {class: "soc-next"},
        h("h3", {}, "What to check next"), h("ol", {}, checks.map(check => h("li", {}, check))),
        indicatorLink)),
    performedChecks,
    copy.fallback
  ], copy.button);
}

function referenceComparison(file) {
  const button=h("input",{type:"file","aria-label":"Reference copy"});
  const message=h("p",{class:"comparison-result","aria-live":"polite"});
  let revision=0;
  button.addEventListener("change",async()=>{
    const turn=++revision;
    const candidate=button.files?.[0];
    message.textContent="";
    if(!candidate)return;
    if(!candidate.size || candidate.size>settings.max_bytes) {
      message.textContent="Choose one non-empty file up to "+bytes(settings.max_bytes)+".";
      return;
    }
    try{
      message.textContent="Computing SHA-256…";
      const hash=await crypto.subtle.digest("SHA-256",await candidate.arrayBuffer());
      if(turn!==revision)return;
      const digest=Array.from(new Uint8Array(hash),n=>n.toString(16).padStart(2,"0")).join("");
      message.replaceChildren(h("strong",{},digest===file.sha256 ?
        "SHA-256 matches. Check the origin of the reference and execution context." :
        "SHA-256 differs. Check version, architecture and distribution source."),
        h("code",{class:"mono"},digest));
    }catch{
      if(turn===revision)message.textContent="Could not check the reference. A local origin and file access are required.";
    }
  });
  return h("details",{class:"reference"},h("summary",{},"Compare with a reference copy"),
    h("p",{},"Choose the same version from a trusted distribution. The browser compares hashes locally. The reference is neither uploaded nor used to change the verdict."),
    button,message);
}

function filePanel(report, created) {
  const file = report.file;
  const copy = copyControl("Copy SHA-256", file.sha256, "SHA-256 copied", 2, "btn tiny");
  return panel("File details", [
    meta([["Format", file.format], ["Size", bytes(file.size)], ["Date", when(created)]]),
    h("div", {class: "file-hash"}, h("h3", {}, "File SHA-256"), copy.button),
    h("code", {class: "mono"}, file.sha256), copy.fallback,
    referenceComparison(file),
    h("details", {}, h("summary", {}, "Technical details"), meta([
      ["Analysis", h("code", {class: "mono"}, report.analysis_id)],
      ...["sha1", "md5"].map(key => [key.toUpperCase(), h("code", {class: "mono"}, file[key])])
    ]))
  ]);
}

function attackPanel(id, report) {
  if (report.attack.length) {
    return panel("MITRE ATT&CK", [
      h("p", {class: "panel-note"}, "These are possible techniques inferred from file content. Confirm their use by correlating the source with host events."),
      table(["Technique", "Evidence in file", "How to verify", "Source"], report.attack.map(({ value, basis, evidence_ids }) => [
        value.id + " " + value.technique,
        (basis === "static_source_candidate" ? "" : "capa rule · ") + value.rule,
        value.verify || "Correlate the capability with process telemetry in EDR.", refs(id, evidence_ids)
      ]))
    ], null, false);
  }
  if (["PowerShell","Word DOCX","Word DOCM"].includes(report.file.format)) {
    return panel("MITRE ATT&CK", empty("Insufficient evidence for a technique mapping",
      "The inspected actions did not match supported techniques. Delivery requires mail, browser or EDR events."), null, false);
  }
  const capa = report.static_analysis.find(stage => stage.id === "capa");
  if (capa?.status === "ok") {
    return panel("MITRE ATT&CK", empty("No static technique matches",
      "Determine the delivery mechanism using mail logs, EDR and download events."), null, false);
  }
  const hint = capa?.status === "unavailable" ? "capa is unavailable in the local analyzer."
    : (capa?.message || "A static capa result is required.");
  return panel("MITRE ATT&CK", empty("Insufficient evidence for a technique mapping", hint), null, false);
}

function hypothesisHint(id, report) {
  if (report.ai.claims.length) return null;
  const saved = report.provenance?.model;
  let detail;
  if (report.ai.status === "error") detail = "The model request failed. Details for this run are shown above.";
  else if (report.ai.rejected.length) detail = "The proposed explanations failed evidence or citation checks.";
  else if (report.ai.status === "ok") detail = "The model returned no hypotheses.";
  else if (!saved && report.ai.status === "skipped") detail = "The model was not called in this run.";
  return h("div", {}, detail ? h("p", {}, detail) : null,
    a("Open content summary", caseUrl(id)),
    settings.model ? h("p", {}, "The current selected model is " + settings.model + ". ",
      retryButton(id, "Reanalyze with model " + settings.model)) :
      h("p", {}, "Configure the server model using ATW_LLM_MODEL at startup. ", a("Server settings", "#settings")));
}

function detailsPage(d,r,tab,ev){
  const id=d.id;
  const exports=r?h("div",{class:"actions"},...["json","md","pdf"].map(f=>h("a",{class:"btn tiny",href:"/api/analyses/"+id+"/report?format="+f,download:"ATW-"+id+"."+f},f.toUpperCase()))):null;
  const head=[a("← History","#history","back"),heading(d.name,"",exports)];
  if(!r)return [...head,panel("Analysis progress",stepList(d.stages),badge(d.status)),d.error?h("p",{class:"error"},d.error):null,d.status==="failed"?retryButton(id):null];
  const nav=h("nav",{class:"tabs","aria-label":"Analysis sections"},Object.entries(tabs).map(([k,v])=>a(v,caseUrl(id,k),tab===k?"active":"")));
  const results=(()=>{switch(tab){
  case "overview": {
    const policyHash = r.provenance?.policy_sha256;
    const changed = policyHash && settings.policy_sha256 && policyHash !== settings.policy_sha256;
    return [changed ? h("p", {class: "notice"},
      "This run used a different verdict policy. Reanalyze against the current catalogue.") : null,
      (r.behavior?.archived || (settings.version && r.provenance?.app_version && r.provenance.app_version!==settings.version)
        || (r.provenance?.analysis_profile && settings.analysis_profile && r.provenance.analysis_profile!==settings.analysis_profile)
        || (r.provenance?.yara_sha256 && settings.sandbox.raw?.ruleset?.sha256 && r.provenance.yara_sha256!==settings.sandbox.raw.ruleset.sha256)) ? h("p", {class:"notice"},
        "Evidence is from an earlier run. To use the current analyzers, ",
        retryButton(id, "Reanalyze content")) : null,
      summaryPanel(r), h("div", {class: "columns"}, filePanel(r, d.created),
        panel("Analysis coverage", [
          h("p", {}, "ATW inspects file content without launching it. Establish execution and network activity from logs."),
          h("details", {}, h("summary", {}, "Limited checks"), list(r.limitations)),
          retryButton(id, changed ? "Retry with current policy" : "Reanalyze")
        ]))];
  }
  case "static":return [r.yara ? panel("Local YARA rules",[
      h("p",{},badge(r.yara.status)," ",r.yara.message),
      r.yara.ruleset ? h("details",{},h("summary",{},"Ruleset contents and fingerprint"),
        meta([["Ruleset",r.yara.ruleset.version],["Rules",r.yara.ruleset.count],["Objects scanned",r.yara.targets??"—"],
          ["SHA-256",h("code",{class:"mono"},r.yara.ruleset.sha256)]])) : null,
      r.yara.hits.length ? table(["Rule","Meaning","Location","Source"],r.yara.hits.map(x=>[
        h("code",{class:"mono"},x.rule),x.description,x.where,refs(id,x.evidence_ids)])) : null,
      h("p",{class:"muted"},"Matches identify byte patterns. An absence of matches does not establish safety.")
    ]) : null,h("div",{class:"columns"},panel("Tools",stepList(d.stages.filter(s=>s.id!=="ai"))),
    panel("Capabilities and signals",r.capabilities.some(c=>!r.yara || c.kind!=="yara_match")?list(r.capabilities.filter(c=>!r.yara || c.kind!=="yara_match").map(c=>h("span",{},show(c.value),c.explanation?" · "+c.explanation:""," ",refs(id,c.evidence_ids)))):empty("No matches")))];
  case "reverse":return [panel("Functions",r.reverse_engineering.functions.length?r.reverse_engineering.functions.map(f=>{
    const v=f.value;return h("details",{},h("summary",{},v.name+" · "+v.address+" · "+(f.kind==="decompiled_function"?"Ghidra":"objdump")),h("p",{},v.priority_reason||(v.reasons||[]).join(", ")),
      h("p",{}, "Direct calls · "+(v.calls?.join(", ")||"none in the sample")),refs(id,f.evidence_ids),
      ...(v.eax_before_return?[h("p",{},"In this fragment EAX receives the following value immediately before return "+v.eax_before_return.value+".")]:[]),
      h("pre",{},v.pseudocode||v.instructions?.join("\n")||v.error||"Pseudocode unavailable."));}):empty("No functions extracted")),
    panel("Reverse engineering coverage",stepList(d.stages.filter(s=>s.id==="ghidra"||s.id==="disasm")))];
  case "ai":return [panel("Local model hypotheses",[h("p",{class:"notice"},r.ai.message),
    hypothesisHint(id,r),
    ...(r.ai.claims.length?[h("p",{},"Check whether each explanation follows from its source. The verdict is computed independently by rules using tool evidence.")]:[]),
    meta([["Status",badge(r.ai.status)],["Citation checks",r.ai.claims.length+" groups"],["Rejected",r.ai.rejected.length]]),
    ...r.ai.claims.map(c=>h("div",{},h("p",{},c.analyst_note),
      h("details",{},h("summary",{},"Citations and sources"),
        c.support?.length?c.support.map(q=>h("p",{},refs(id,[q.evidence_id])," · ",h("code",{},q.quote))):refs(id,c.evidence_ids))))]),
    ...(r.ai.rejected.length?[panel("Rejected hypotheses",list(r.ai.rejected.map(c=>
      h("span",{},c.reason," · ",(c.evidence_ids||[]).join(", ")))) )]:[]),
    panel("Verdict basis",h("p",{},r.behavior?.basis.text || r.verdict.reason," ",refs(id,r.behavior?.basis.evidence_ids || r.verdict.evidence_ids)))];
  case "ioc":return [panel("Indicators and observed strings",r.indicators.length?table(["Type","Value","Status","Location","Evidence"],r.indicators.map(i=>[indicatorLabels[i.type]||i.type,
    h("code",{class:"mono"},i.value),badge(i.level),h("span",{class:"mono"},i.location+(i.intel_source?" / "+i.intel_source:"")),refs(id,i.evidence_ids)])):empty("No artifacts extracted"),null,false)];
  case "attack":return [attackPanel(id,r)];
  case "evidence":{
    const rawBody=h("div",{}),sel=h("select",{"aria-label":"Tool"},Object.keys(r.raw_artifacts).map(k=>h("option",{value:k},settings.stage_names[k]||k)));
    const load=b("Open output",async()=>{load.disabled=true;try{rawBody.replaceChildren(h("pre",{},show(await api("analyses/"+id+"/raw/"+sel.value))));}catch(err){rawBody.textContent=err.message;}finally{load.disabled=false;}});
    const search=h("input",{type:"search",placeholder:"ID, type or value","aria-label":"Filter evidence",value:ev||""}), out=h("div",{}); let max=40;
    function evidenceList(){const query=search.value.trim().toLowerCase();const matches=r.evidence.filter(e=>[e.id,e.kind,evidenceLabels[e.kind]||"",show(e.value)].some(x=>x.toLowerCase().includes(query)));
      const nodes=matches.slice(0,max).map(e=>h("details",{class:"evidence"+(ev===e.id?" selected":""),open:(ev===e.id)?"":null},
        h("summary",{},evidenceLabels[e.kind]||e.kind," ",h("span",{class:"evidence-id"},e.id)),
        h("p",{class:"mono"},(settings.stage_names[e.stage]||e.stage)+" · "+e.kind+" · "+e.where),h("p",{},e.note),h("pre",{},show(e.value)),
        r.raw_artifacts[e.stage]?b("Show original source",async()=>{sel.value=e.stage;load.click();rawBody.scrollIntoView({block:"start"});},"btn tiny"):null));
      if(matches.length>max)nodes.push(b("Show more",()=>{max+=40;evidenceList();}));out.replaceChildren(...(nodes.length?nodes:[empty("No matches")]));}
    search.addEventListener("input",()=>{max=40;evidenceList();});evidenceList();
    return [panel("Technical evidence",[
      h("p",{class:"muted"},"E-… identifies a record within this analysis."),
      h("div",{class:"bar"},search),out
    ]),panel("Original output",[h("div",{class:"bar"},sel,load),rawBody])];}
  default:return [empty("Section not found")];}})();return [...head,nav,...results];
}
function retryButton(id,label="Reanalyze"){return b(label,async e=>{e.currentTarget.disabled=true;try{const r=await api("analyses/"+id+"/retry",{method:"POST",headers:{"X-ATW-Request":"1"}});location.hash=caseUrl(r.id);}catch(err){toast(err.message);render();}});}
function settingsPage(audit){const s=settings;
  return [heading("Environment settings","Active configuration of the local instance."),h("div",{class:"columns"},panel("Analyzer",meta([["Version",s.version],["Isolation",badge(s.sandbox.status)],["Self-check",s.sandbox.message],["File size",bytes(s.max_bytes)],
    ["Storage limits",s.max_samples+" samples / "+s.max_runs+" analyses"],["Local model",s.model||"Disabled"],["Endpoint",s.endpoint||"—"]])),
    panel("Verdict policy",meta([["Version","local-policy-v2"],["YARA ruleset",s.sandbox.raw?.ruleset?.count ? s.sandbox.raw.ruleset.version+" · rules "+s.sandbox.raw.ruleset.count : "Check the ruleset"],["Catalogue",s.catalog?.path ? h("code",{class:"mono"},s.catalog.path) : "Empty catalogue"],
      ["Trusted hashes",s.catalog?.known_good ?? "—"],["Malicious hashes",s.catalog?.known_bad ?? "—"],["Conflicts",s.catalog?.conflicts ?? "—"],
      ["Policy SHA-256",h("code",{class:"mono"},s.policy_sha256)],["Updates","Restart ATW after editing the catalogue."]]))),
    panel("Installed tools",table(["Tool","Availability","CLI version"],Object.entries(s.sandbox.raw?.available||{}).map(([name,ok])=>[name,badge(ok?"ok":"unavailable"),s.sandbox.raw?.versions?.[name]||"—"])),null,false),
    panel("Activity log",audit.length?table(["Time","Event","Analysis"],audit.map(x=>[when(x.at),x.action,a(x.run_id,caseUrl(x.run_id),"mono")])):empty("No events yet"),null,false)];}
async function render(){
  const my=++rev;clearTimeout(refresh);
  const [route="dashboard",id,tab="overview",ev]=location.hash.slice(1).split("/");const page=route||"dashboard";
  try{
    settings=await api("settings");
    if(my!==rev)return;
    const lab=settings.sandbox.raw?.isolation_profile==="seccomp";
    $("#health").textContent=settings.sandbox.status==="ok"?(lab?"Labs only · seccomp":"Local environment"):"Isolation failed";
    $("#health").className="health"+(settings.sandbox.status==="ok"&&!lab?"":" bad");
    $("#crumb").textContent=names[page]||"Section";document.title=($("#crumb").textContent)+" · ATW";
    for(const el of document.querySelectorAll("[data-route]"))el.classList.toggle("active",el.dataset.route===(page==="case"?"history":page));
    let children, poll=false;
    if(page==="submit")children=submit();
    else if(page==="settings")children=settingsPage(await api("audit"));
    else if(page==="case"){
      const d=await api("analyses/"+encodeURIComponent(id));const r=d.status==="done"?await api("analyses/"+d.id+"/report"):null;
      children=detailsPage(d,r,tab,ev);poll=["running","queued"].includes(d.status);
    }else if(["dashboard","queue","history"].includes(page)){
      const rows=await api("analyses");children=page==="dashboard"?overview(rows):history(rows,page==="queue");poll=page==="queue"||(page==="dashboard"&&rows.some(r=>["running","queued"].includes(r.status)));
    }else{children=[empty("Section not found","",a("Go to overview","#dashboard"))];}
    if(my!==rev)return;main.replaceChildren(...children.filter(Boolean));if(poll)refresh=setTimeout(render,1600);
  }catch(err){if(my===rev){main.replaceChildren(heading("Could not open the section"),h("p",{class:"error"},err.message),b("Retry",render));}}
}
window.addEventListener("hashchange",()=>{window.scrollTo(0,0);render();});render();
