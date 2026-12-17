"""Submit ordinary files to an isolated temporary ATW instance. Never execute samples."""
import argparse
from collections import Counter
from hashlib import sha256
import http.client
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from artifact_triage import VERSION


def call(port,path,data=None,name=None):
    headers={"X-ATW-Request":"1","Content-Type":"application/octet-stream"}
    if name:
        headers["X-Sample-Name"]=quote(name)
    conn=http.client.HTTPConnection("127.0.0.1",port,timeout=12)
    try:
        conn.request("GET" if data is None else "POST","/api/"+path,data,headers)
        response=conn.getresponse()
        obj=json.loads(response.read())
        if response.status>=400:
            raise ValueError(str(obj)[:180])
        return obj
    finally:
        conn.close()


def proof(report):
    ids={e["id"] for e in report["evidence"]}
    b=report["behavior"]
    for item in [b["identity"],*b.get("purpose",[]),*b["observations"],*report["attack"],
                 *report["indicators"],*report["yara"]["hits"],*report["findings"]]:
        if not item["evidence_ids"] or not set(item["evidence_ids"])<=ids:
            raise ValueError("Evidence reference missing.")
    for item in [report["verdict"],b["basis"],*report["verdict"]["checks"]]:
        if not set(item["evidence_ids"])<=ids:
            raise ValueError("Invalid verdict evidence reference.")
    if report["verdict"]["label"]!="Inconclusive" and not report["verdict"]["evidence_ids"]:
        raise ValueError("Verdict has no cited basis.")


def process(port,path,repeat,expected=None,trace=None):
    attr=path.stat()
    if not stat.S_ISREG(attr.st_mode) or not 0<attr.st_size<=12*1024*1024:
        raise ValueError("A regular nonempty file up to 12 MiB is required.")
    with path.open("rb") as src:
        data=src.read(12*1024*1024+1)
    digest=sha256(data).hexdigest()
    t=time.monotonic()
    job=call(port,"samples",data,path.name)
    if job["duplicate"]:
        job=call(port,"analyses/"+job["id"]+"/retry",b"")
    ref="analyses/"+job["id"]
    while time.monotonic()-t<720:
        state=call(port,ref)
        if state["status"]=="failed":
            raise RuntimeError(state["error"])
        if state["status"]=="done":
            break
        time.sleep(.12)
    else:
        raise TimeoutError("Analysis did not finish before the deadline.")
    r=call(port,ref+"/report")
    if r["file"]["sha256"]!=digest or r["provenance"]["dynamic_execution"] or r["provenance"]["app_version"]!=VERSION:
        raise ValueError("Hash, analysis mode or version mismatch.")
    proof(r)
    if trace is not None:
        (trace/(digest+"-"+str(repeat)+".json")).write_text(json.dumps(r,ensure_ascii=False))
    status={x["id"]:x["status"] for x in r["static_analysis"]}
    reasons=[k for k,s in status.items() if s=="error"]
    if expected and r["file"]["format"]!=expected:
        reasons.append("format")
    if expected in ("PE","ELF"):
        for k in ("identify","structure","strings","yara","disasm"):
            if status[k] not in ("ok","partial"):
                reasons.append(k)
        if not r["behavior"].get("purpose") or not any(e["kind"]=="architecture" for e in r["evidence"]):
            reasons.append("profile")
    if status["ai"]!="skipped":
        reasons.append("AI must be disabled")
    return {"sha256":digest,"bytes":len(data),"round":repeat,"format":r["file"]["format"],
            "verdict":r["verdict"]["label"],"rule":r["verdict"]["rule"],"status":status,
            "evidence":len(r["evidence"]),"roles":sum(x["source"]=="Possible role" for x in r["behavior"]["purpose"]),
            "has_content":bool(r["behavior"]["purpose"] or r["behavior"]["observations"]),
            "matches":[x["rule"] for x in r["yara"]["hits"]],"errors":sorted(set(reasons)),
            "secs":round(time.monotonic()-t,2)}


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("paths",type=Path,nargs="*")
    ap.add_argument("--repeat",type=int,choices=(1,2,3),default=1)
    ap.add_argument("--out",type=Path)
    args=ap.parse_args()
    if args.out and args.out.exists():
        ap.error("Choose a new output path for the protocol.")
    if args.paths:
        files=[(p,None) for p in args.paths]
    else:
        files=[(Path("/usr/bin/ls"),"ELF"),(Path("/usr/bin/true"),"ELF")]
        win=Path("/mnt/c/Windows/System32")
        if win.is_dir():
            files += [(win/n,"PE") for n in ("whoami.exe","notepad.exe") if (win/n).is_file()]
    if not 1<=len(files)<=48:
        ap.error("Supply 1 to 48 individual files.")
    rows=[]
    errors=[]
    with tempfile.TemporaryDirectory(prefix="artifact_triage-real-") as td, tempfile.TemporaryFile(mode="w+") as log:
        policy=Path(td)/"policy.json"
        policy.write_text('{"hashes":[],"indicators":[]}')
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            port=sock.getsockname()[1]
        env={**os.environ,"ATW_LLM_MODEL":"","ATW_POLICY":str(policy),"ATW_DATA":td}
        proc=subprocess.Popen([sys.executable,"scripts/serve.py","--port",str(port)],cwd=ROOT,env=env,stdout=log,stderr=log)
        try:
            for _ in range(150):
                if proc.poll() is not None:
                    log.seek(0)
                    raise RuntimeError("Server error. "+log.read()[-500:])
                try:
                    settings=call(port,"settings")
                    break
                except OSError:
                    time.sleep(.12)
            else:
                raise TimeoutError("ATW did not start.")
            sandbox=settings["sandbox"]
            if sandbox["status"]!="ok" or settings["version"]!=VERSION or settings["model"] or settings["catalog"]["path"]!=str(policy.resolve()):
                raise RuntimeError("Check the version and isolation. "+sandbox["message"])
            info=sandbox["raw"]
            if not info["available"].get("yara") or not info.get("ruleset",{}).get("count"):
                errors.append("Check YARA and the local ruleset.")
            print(f"ATW {VERSION} · YARA {info['versions'].get('yara','unavailable')} · rules {info['ruleset'].get('count',0)} · temporary store, empty catalogue, AI disabled",flush=True)
            for rnd in range(1,args.repeat+1):
                for i,(path,expected) in enumerate(files,1):
                    try:
                        row=process(port,path,rnd,expected)
                        rows.append({**row,"index":i})
                        print(f"{rnd}/{args.repeat} · {i} · {path.name!r} · {row['format']} · {row['verdict']} · YARA {len(row['matches'])} · {row['secs']} s · {row['errors'] or 'OK'}",flush=True)
                        if row["errors"]:
                            errors.append(f"{rnd}/{i} · "+", ".join(row["errors"]))
                    except (OSError,KeyError,ValueError,RuntimeError,http.client.HTTPException) as exc:
                        errors.append(f"{rnd}/{i} · {type(exc).__name__}")
                        print(f"Error {rnd}/{i} · {str(exc)[:200]!r}",flush=True)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(12)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
    seen={}
    for r in rows:
        signal=(r["sha256"],r["format"],r["rule"],sorted(r["matches"]),r["status"],r["roles"])
        if seen.setdefault(r["index"],signal)!=signal:
            errors.append(f"Repeat result differs for file {r['index']}.")
    result={"version":VERSION,"ok":not errors,"errors":errors,"files":len(files),"runs":len(rows),"rows":rows,
            "tools":info["versions"],"availability":info["available"],"ruleset":info["ruleset"],
            "verdicts":dict(Counter(r["verdict"] for r in rows))}
    if args.out:
        with args.out.open("x",encoding="utf-8") as out:
            json.dump(result,out,ensure_ascii=False,indent=2)
    print("Technical verification",result["ok"],"· runs",len(rows),"· verdicts",result["verdicts"])
    for error in errors:
        print("Review ·",error)
    return int(bool(errors))


if __name__=="__main__":
    sys.exit(main())
