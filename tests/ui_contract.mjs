// Offline view-contract test. A minimal element tree exercises the actual JS
// rendering functions on a real exported report. No browser/layout is emulated.
import { readFileSync } from "node:fs";
import vm from "node:vm";
import assert from "node:assert/strict";
const base = new URL("../",import.meta.url);
const report = JSON.parse(readFileSync(new URL("tests/data/ATW_sample_report.json",base)));
class Element {
  constructor(tag){this.tag=tag;this.attrs={};this.nodes=[];this.value="";this.handlers={};this.classList={toggle(){},add(){},remove(){}};}
  setAttribute(k,v){this.attrs[k]=String(v);if(k==="value")this.value=String(v);if(k==="hidden")this.hidden=true;}
  addEventListener(k,v){this.handlers[k]=v;}
  append(...items){this.nodes.push(...items);}
  replaceChildren(...items){this.nodes=items;}
  focus(){this.focused=true;}
  select(){this.selectedText=this.value;}
  set textContent(v){this.nodes=[v];}
  get textContent(){return this.nodes.flat(Infinity).map(v=>v instanceof Element?v.textContent:String(v)).join(" ");}
}
const elements=new Map();
const document={
  createElement:t=>new Element(t),createElementNS:(_,t)=>new Element(t),createTextNode:t=>String(t),
  querySelector(s){if(!elements.has(s))elements.set(s,new Element("div"));return elements.get(s);},querySelectorAll:()=>[]
};
const dummySettings={sandbox:{status:"ok",message:"checked"},max_bytes:12582912,stage_names:{},model:null};
const state={...report.file,name:report.file.name,id:report.analysis_id,created:report.generated_at,status:"done",verdict:report.verdict.label,stages:report.static_analysis};
const clipboard={
  text:"",
  blocked:false,
  async writeText(value){if(this.blocked)throw Error("Clipboard permission denied");this.text=value;}
};
const context=vm.createContext({document,Node:Element,window:{addEventListener(){}},location:{hash:"#dashboard"},setTimeout,clearTimeout,
  navigator:{clipboard},
  fetch:async path=>({ok:true,json:async()=>path.endsWith("settings")?dummySettings:[state]}),console,report,state,dummySettings});
vm.runInContext(readFileSync(new URL("artifact_triage/web/app.js",base),"utf8"),context);
await new Promise(resolve=>setImmediate(resolve));
const text=code=>vm.runInContext(code,context).filter(Boolean).map(n=>n.textContent).join(" ");
assert.match(text("overview([state])"),/wx-layout-pe\.bin/);
assert.match(text("overview([])"),/No analyses yet/);
assert.match(text("submit()"),/Start analysis/);
assert.match(text("history([],true)"),/Queue is empty/);
for(const [tab,expected] of Object.entries({overview:"Suspicious",static:"Tools",reverse:"ledger_value",ai:"Local model disabled",ioc:"ledger.example.test",attack:"MITRE ATT&CK",evidence:"Original output"})){
  assert.ok(text("detailsPage(state,report,"+JSON.stringify(tab)+")").includes(expected),tab);
}
const id=report.verdict.evidence_ids[0];
assert.ok(text("detailsPage(state,report,'evidence',"+JSON.stringify(id)+")").includes(id));
assert.match(text("settingsPage([])"),/Activity log/);
const legacy={analyst_note:"Гипотеза v0.1",evidence_ids:[id]};
report.ai={...report.ai,claims:[legacy],rejected:[]};
assert.ok(text("detailsPage(state,report,'ai')").includes(legacy.analyst_note));
report.ai.claims[0]={...legacy,support:[{evidence_id:id,quote:"literal-source-quote"}]};
assert.ok(text("detailsPage(state,report,'ai')").includes("literal-source-quote"));
report.ai.rejected.push({reason:"Цитата отсутствует",evidence_ids:["E-9999"]});
assert.ok(text("detailsPage(state,report,'ai')").includes("Цитата отсутствует"));
const summaryView = text("detailsPage(state,report,'overview')");
assert.match(summaryView,/entry point falls inside section \.text/);
assert.match(summaryView,/What to check next/);
assert.match(summaryView,/ledger\.example\.test/);
assert.match(summaryView,/relationship to a process is unknown/);
assert.match(summaryView,/Write and execute permissions/);
assert.doesNotMatch(summaryView,/Гипотеза v0\.1|literal-source-quote/);
assert.match(text("detailsPage(state,report,'attack')"),/Insufficient evidence for a technique mapping/);
assert.match(text("detailsPage(state,{...report,verdict:{label:'Inconclusive',rule:'unknown',evidence_ids:[]}},'overview')"),
  /Inconclusive/);
dummySettings.policy_sha256 = "current";
dummySettings.catalog = {path:"/config/policy.json",known_good:1,known_bad:0,conflicts:0};
assert.match(text("settingsPage([])"),/Trusted hashes 1/);
context.previousCase = {...report,behavior:undefined,provenance:{policy_sha256:"previous"},
  verdict:{label:"Inconclusive",rule:"unknown",evidence_ids:[],checks:[
    {label:"SHA-256 comparison",detail:"The catalogue is empty.",evidence_ids:["E-0003"]},
    {label:"YARA",detail:"Tool unavailable.",evidence_ids:[]}
  ]}};
const previous = text("detailsPage(state,previousCase,'overview')");
assert.match(previous,/Retry with current policy/);
assert.match(previous,/The catalogue is empty/);
assert.match(previous,/approved software reference/);
assert.match(previous,/YARA\s+—\s+Tool unavailable/);
function descendants(node){
  return [node,...node.nodes.filter(child=>child instanceof Element).flatMap(descendants)];
}
const card = descendants(vm.runInContext("summaryPanel(report)",context));
const entryLink = card.find(node=>node.tag==="a" && node.textContent==="Entry point");
assert.equal(entryLink.attrs.href,"#case/"+report.analysis_id+"/evidence/"+id);
const copy = card.find(node=>node.tag==="button" && node.textContent==="Copy to case notes");
const fallback = card.find(node=>node.tag==="textarea");
await copy.handlers.click();
assert.match(clipboard.text,/ATW verdict — Suspicious/);
assert.ok(clipboard.text.includes(report.file.sha256));
assert.ok(clipboard.text.includes(id));
assert.doesNotMatch(clipboard.text,/Гипотеза v0\.1|literal-source-quote/);
assert.ok(fallback.hidden);
const suspiciousTicket = clipboard.text;
const previousCopy = descendants(vm.runInContext("summaryPanel(previousCase)",context))
  .find(node=>node.tag==="button" && node.textContent==="Copy to case notes");
await previousCopy.handlers.click();
assert.match(clipboard.text,/Checks performed\nSHA-256 comparison — The catalogue is empty/);
assert.match(clipboard.text,/Evidence — E-0003/);
clipboard.blocked=true;
await copy.handlers.click();
assert.ok(!fallback.hidden && fallback.focused);
assert.equal(fallback.selectedText,suspiciousTicket);
// A string matched in raw PDF or archive bytes is available for review in IOC.
clipboard.blocked=false;
for (const [format,name] of [["PDF","bulletin.pdf"],["ZIP","form.docx"],["Archive","case.7z"]]) {
  context.sampleReport = {...report, file:{...report.file,format,name},
    verdict:{label:"Inconclusive",rule:"unknown",evidence_ids:[]},
    indicators:[{type:"domain",value:"raw-byte.example.test",location:"0x373 / ascii",level:"candidate",evidence_ids:["E-0008"]}]};
  const documentCard = descendants(vm.runInContext("summaryPanel(sampleReport)",context));
  const button = documentCard.find(n=>n.tag==="button" && n.textContent==="Copy to case notes");
  await button.handlers.click();
  assert.doesNotMatch(clipboard.text,/raw-byte\.example\.test/);
  assert.ok(clipboard.text.includes("SHA-256"));
  assert.ok(clipboard.text.includes(format==="PDF" ? "page text" : "container contents"));
  assert.match(text("detailsPage(state,sampleReport,'ioc')"),/raw-byte\.example\.test/);
}
console.log("PASS offline UI views, archived reports, source links and both paths for copying to SOAR.");

// The SOC view stays usable without model output, and action evidence opens a record.
const line = {id:"E-0100",stage:"structure",kind:"source_statement",where:"line 2",
  value:{operation:"process_list",line:"Get-Process"}};
context.sourceReport = {...report,file:{...report.file,name:"inventory.ps1",format:"PowerShell"},
  evidence:[...report.evidence,line],ai:{status:"skipped",message:"Local model disabled.",claims:[],rejected:[]},
  verdict:{label:"Inconclusive",rule:"unknown",evidence_ids:[]},indicators:[],
  behavior:{identity:{text:"Сценарий PowerShell.",evidence_ids:[]},observations:[{text:"Requests the process list.",evidence_ids:[line.id]}],
    limits:["Выполнение проверяется по EDR."],basis:{text:"The catalogue is empty.",evidence_ids:[]},followup:["Сверь процесс по EDR."]},
  attack:[{basis:"static_source_candidate",evidence_ids:[line.id],value:{id:"T1057",technique:"Process Discovery",rule:"Список процессов",verify:"Review parent in EDR."}}]};
dummySettings.model="artifact_triage-qwen";
const sourceCard=descendants(vm.runInContext("summaryPanel(sourceReport)",context));
assert.ok(sourceCard.find(n=>n.tag==="a" && n.textContent==="line 2").attrs.href.endsWith("/evidence/E-0100"));
assert.match(text("detailsPage(state,sourceReport,'overview')"),/File identity and possible behavior/);
assert.match(text("detailsPage(state,sourceReport,'ai')"),/Reanalyze with model artifact_triage-qwen/);
assert.match(text("detailsPage(state,sourceReport,'attack')"),/T1057 Process Discovery/);
assert.match(text("detailsPage(state,sourceReport,'attack')"),/Review parent in EDR/);
clipboard.blocked=false;
await sourceCard.find(n=>n.tag==="button" && n.textContent==="Copy to case notes").handlers.click();
assert.match(clipboard.text,/Requests the process list/);
assert.match(clipboard.text,/E-0100/);
assert.match(text("detailsPage(state,{...sourceReport,behavior:{...sourceReport.behavior,archived:true}},'overview')"),/Reanalyze content/);
console.log("PASS content, sources, model retry, ATT&CK and case summary.");
