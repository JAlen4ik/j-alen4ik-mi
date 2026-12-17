"""Acceptance against the operator's running instance, with real installed tools."""
import argparse
import json
import re
from pathlib import Path
import time
import urllib.request

ROOT=Path(__file__).resolve().parents[1]
NAMES=("identify","structure","strings","yara","capa","floss","die","disasm","ghidra","ai")


def ghidra_matches_source(filename, rows):
    funcs = [f["value"] for f in rows if f["kind"] == "decompiled_function" and f["value"].get("pseudocode")]
    def labels(f):
        return [name.split("@")[0].lstrip("_") for name in f.get("calls", [])]
    if filename == "notice-elf.bin":
        indexed = {f["name"].lstrip("_"):f for f in funcs}
        return all(caller in indexed and callee in labels(indexed[caller])
                   for caller,callee in (("main","write_notice"),("write_notice","puts")))
    return any((f.get("name","").lstrip("_") == "ledger_value" or
                f.get("address","").lower().removeprefix("0x").lstrip("0") == "140001006") and
               re.search(r"\breturn\s+(?:0x2a|42)[uUlL]*\s*;", f["pseudocode"], re.I)
               for f in funcs)
def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--port",type=int,default=8765)
    parser.add_argument("--require",nargs="+",choices=NAMES,default=["identify","structure","strings","disasm"])
    args=parser.parse_args()
    base="http://127.0.0.1:"+str(args.port)
    def call(url,data=None,headers=None):
        req=urllib.request.Request(base+url,data=data,headers=headers or {})
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req,timeout=20) as res:
            return json.load(res)
    settings=call("/api/settings")
    if settings["sandbox"]["status"]!="ok":raise SystemExit(settings["sandbox"]["message"])
    failed=[]
    for fname in ("notice-elf.bin","ledger-pe.bin"):
        headers={"X-ATW-Request":"1","Content-Type":"application/octet-stream","X-Sample-Name":fname}
        sub=call("/api/samples",(ROOT/"fixtures/samples"/fname).read_bytes(),headers)
        rid=sub["id"]
        if sub["duplicate"]:rid=call("/api/analyses/"+rid+"/retry",b"",headers)["id"]
        for _ in range(750):
            d=call("/api/analyses/"+rid)
            if d["status"] in ("done","failed"):break
            time.sleep(1)
        if d["status"]!="done":raise SystemExit(str(d))
        r=call("/api/analyses/"+rid+"/report")
        print(fname,rid,r["verdict"]["label"])
        for s in r["static_analysis"]:
            print("  ",s["id"],s["status"],s["message"])
            if s["id"] in args.require and s["status"] not in ("ok","partial"):
                failed.append(fname+" / "+s["id"])
                if s["id"] == "ghidra" and s["status"] == "error":
                    cli = call(f"/api/analyses/{rid}/raw/ghidra").get("cli", {})
                    if cli:
                        print("     analyzeHeadless exit =", cli.get("exit"), "truncated =", cli.get("truncated"))
                        for stream in ("stderr", "stdout"):
                            tail = cli.get(stream, "")[-3500:].rstrip()
                            if tail:
                                print("     " + stream, tail, sep="\n")
        for stage,field in (("capa","rules"),("floss","strings"),("die",None)):
            if stage in args.require:
                raw=call("/api/analyses/"+rid+"/raw/"+stage)
                try:
                    parsed=json.loads(raw["cli"]["stdout"])
                    if raw["cli"]["truncated"] or raw["cli"]["exit"] or (field and field not in parsed):
                        raise ValueError("missing or truncated result")
                except (ValueError,TypeError,KeyError):
                    failed.append(fname+" / unverified JSON "+stage)
        if "yara" in args.require and fname=="ledger-pe.bin" and not any(e["kind"]=="yara_match" and e["value"]=="ATW_training_marker" for e in r["evidence"]):
            failed.append(fname+" / YARA control rule did not match")
        if "ghidra" in args.require and not ghidra_matches_source(fname,r["reverse_engineering"]["functions"]):
            failed.append(fname+" / pseudocode/direct calls did not match the source fixture")
        if "ai" in args.require:
            claims, rejected = r["ai"]["claims"], r["ai"]["rejected"]
            print(f"     AI · accepted {len(claims)}, rejected {len(rejected)}")
            for claim in claims:
                print("      ", ", ".join(claim["evidence_ids"]), claim["interpretation"], claim["analyst_note"])
                for ref in claim.get("support", []):
                    print("         Citation", ref["evidence_id"], "·", repr(ref["quote"]))
            for claim in rejected:
                refs = ", ".join(f"{ref['evidence_id']} {ref['quote']!r}" for ref in claim["support"])
                print("       Rejected", refs, "·", claim["reason"])
            if not claims or rejected:
                failed.append(fname+" / no usable hypotheses or rejected citations")
    if failed:raise SystemExit("Unmet conditions: "+", ".join(failed))

if __name__=="__main__":main()
