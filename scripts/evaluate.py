"""End-to-end benchmark over real HTTP on the bundled, never-executed corpus."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request

import psutil

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from artifact_triage import VERSION, ai

FIX = ROOT/"fixtures/samples"
TARGETS = {
    "training-record.txt":["The string https://telemetry.example.test/health exists in the file."],
    "ledger-pe.bin":["The selected ledger_value code returns constant 42 (0x2a)."],
    "notice-elf.bin":["main calls write_notice directly.", "write_notice calls puts directly."],
    "wx-layout-pe.bin":["The entry point is in section .text with W+X flags."],
    "training-archive.zip":["ZIP format identified. Member contents were not inspected."],
    "prompt-note.txt":["Text identified. There is no evidence of command execution."],
}
ORDER = ("training-record.txt","wide-record.bin","ledger-pe.bin","notice-elf.bin","wx-layout-pe.bin","known-reference.txt",
         "training-archive.zip","truncated-header.bin","opaque.bin","prompt-note.txt")
HEAD = {"Content-Type":"application/octet-stream","X-ATW-Request":"1"}


def http(base,path,data=None,headers=None,as_json=True):
    req=urllib.request.Request(base+path,data=data,headers=headers or {})
    op=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with op.open(req,timeout=30) as res:
        b=res.read()
    return json.loads(b) if as_json else b


def cpu(p):
    v=p.cpu_times()
    return sum(getattr(v,n,0) for n in ("user","system","children_user","children_system"))


def analyze(base,proc,name):
    p=psutil.Process(proc.pid)
    samples=[]; stop=threading.Event()
    def monitor():
        while not stop.is_set():
            total=0
            for sub in [p,*p.children(recursive=True)]:
                try:total+=sub.memory_info().rss
                except (psutil.NoSuchProcess,psutil.AccessDenied):pass
            samples.append(total)
            stop.wait(.025)
    th=threading.Thread(target=monitor);th.start()
    start=time.perf_counter(); before=cpu(p)
    try:
        rid=http(base,"/api/samples",(FIX/name).read_bytes(),{**HEAD,"X-Sample-Name":name})["id"]
        end=start+550
        while time.perf_counter()<end:
            d=http(base,"/api/analyses/"+rid)
            if d["status"]=="failed":
                raise RuntimeError(d["error"])
            if d["status"]=="done":break
            time.sleep(.035)
        else:raise TimeoutError(name)
        wall=time.perf_counter()-start
        consumed=cpu(p)-before
    finally:
        stop.set();th.join()
    r=http(base,"/api/analyses/"+rid+"/report")
    row={"sample":name,"format":r["file"]["format"],"verdict":r["verdict"]["label"],"wall_ms":round(wall*1000),
         "cpu_s":round(consumed,3),"peak_tree_rss_mib":round(max(samples,default=0)/1048576,2),
         "evidence":len(r["evidence"]),"artifacts":len(r["indicators"]),"stages":{s["id"]:s["status"] for s in r["static_analysis"]},
         "worker_starts":sum(s.get("worker_started") is True for s in r["static_analysis"])}
    return rid,r,row


def main():
    ap=argparse.ArgumentParser();ap.add_argument("--out",type=Path,required=True); args=ap.parse_args();out=args.out.resolve();out.mkdir(parents=True,exist_ok=True)
    truth=json.loads((ROOT/"fixtures/expected.json").read_text());rows=[];checks={};cases=[]
    with tempfile.TemporaryDirectory() as tmp:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
        env={**os.environ,"ATW_DATA":tmp,"ATW_POLICY":str(ROOT/"fixtures/demo-policy.json"),"ATW_LLM_MODEL":""}
        base="http://127.0.0.1:"+str(port)
        with tempfile.TemporaryFile() as log:
            proc=subprocess.Popen([sys.executable,str(ROOT/"scripts/serve.py"),"--port",str(port)],cwd=ROOT,env=env,stdout=log,stderr=log)
            try:
                for _ in range(100):
                    try:settings=http(base,"/api/settings");break
                    except OSError:time.sleep(.08)
                else:raise RuntimeError("Server did not start")
                if settings["sandbox"]["status"]!="ok":raise RuntimeError(settings["sandbox"]["message"])
                for name in ORDER:
                    rid,r,row=analyze(base,proc,name)
                    if name in TARGETS:
                        packet = ai.select(r["evidence"])
                        cases.append({"sample":name,"file_sha256":r["file"]["sha256"],"targets":TARGETS[name],
                                      "packet_sha256":ai.digest(packet),"evidence":packet})
                    rows.append(row)
                    known={e["id"] for e in r["evidence"]}
                    linked=[x["evidence_ids"] for sect in (r["indicators"],r["capabilities"],r["attack"],r["reverse_engineering"]["functions"],[r["verdict"]]) for x in sect]
                    assert all(set(ids)<=known for ids in linked)
                    assert r["file"]["sha256"]==hashlib.sha256((FIX/name).read_bytes()).hexdigest()
                    if name=="training-record.txt":
                        actual={(i["type"],i["value"]) for i in r["indicators"]}
                        expected={(k,v) for k,vals in truth["training_record"].items() for v in vals}
                        tp=len(actual&expected);fp=len(actual-expected);fn=len(expected-actual)
                        checks["artifact_extraction"]={"tp":tp,"fp":fp,"fn":fn,"precision":tp/(tp+fp),"recall":tp/(tp+fn)}
                    if name=="notice-elf.bin":
                        functions={f["value"]["name"]:f["value"]["calls"] for f in r["reverse_engineering"]["functions"] if f["kind"]=="assembly_function"}
                        checks["source_reference_direct_calls"]={n: any(s.split("@")[0]==t for s in functions.get(n,[])) for n,t in truth["elf_direct_call"].items()}
                    if name=="ledger-pe.bin":
                        checks["pe_eax_before_ret"] = any(f["value"].get("eax_before_return",{}).get("value") == 42
                            and f["value"]["name"] == truth["pe_export"] for f in r["reverse_engineering"]["functions"])
                    if name=="wx-layout-pe.bin":
                        path="/api/analyses/"+rid+"/report"
                        (out/"ATW_sample_report.json").write_text(json.dumps(http(base,path+"?include_raw=true"),ensure_ascii=False,indent=2)+"\n")
                        for f in ("md","pdf"):(out/("ATW_sample_report."+f)).write_bytes(http(base,path+"?format="+f,as_json=False))
                        checks["pe_wx_section"]=any(e["kind"]=="entry_in_wx" and e["value"]==truth["pe_entry_section"] for e in r["evidence"])
                    print(name,row["verdict"],row["wall_ms"],flush=True)
            finally:
                proc.terminate()
                try:proc.wait(15)
                except subprocess.TimeoutExpired:proc.kill();proc.wait()
    (out/"model-suite.json").write_text(json.dumps({"app":VERSION,"cases":cases}, ensure_ascii=False, indent=2)+"\n")
    result={"environment":{"system":platform.system(),"kernel":platform.release(),"arch":platform.machine(),"python":platform.python_version(),
             "note":"Linux development environment, no GPU/model. Timings include queue, HTTP and process startup."},
            "configuration":{"parallel_jobs":1,"llm":False,"policy":"fixtures/demo-policy.json","safe_samples":len(rows)},
            "isolation_probe":settings["sandbox"]["raw"],"samples":rows,"checks":checks,
            "summary":{"median_wall_ms":statistics.median(r["wall_ms"] for r in rows),"min_wall_ms":min(r["wall_ms"] for r in rows),
                       "max_wall_ms":max(r["wall_ms"] for r in rows),"max_tree_rss_mib":max(r["peak_tree_rss_mib"] for r in rows)}}
    (out/"validation.json").write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n")
    if checks["artifact_extraction"]["fp"] or checks["artifact_extraction"]["fn"] or not all(checks["source_reference_direct_calls"].values()) or not checks["pe_wx_section"] or not checks["pe_eax_before_ret"]:
        raise SystemExit("Golden expectations failed")


if __name__=="__main__":main()
