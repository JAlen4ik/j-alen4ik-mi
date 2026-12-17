"""One-command acceptance using only the bundled benign ELF and PE fixtures."""
import argparse
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from artifact_triage import VERSION, ai
from scripts.verify_local import NAMES


def read_json(host, port, path):
    conn = http.client.HTTPConnection(host,port,timeout=3)
    try:
        conn.request("GET",path)
        response = conn.getresponse()
        data = response.read(131073)
        if response.status != 200 or len(data)>131072:
            raise ValueError(f"HTTP {response.status} or oversized response")
        return json.loads(data)
    finally:
        conn.close()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--require", nargs="+", choices=NAMES, default=["identify","structure","strings","disasm"])
    ap.add_argument("--model", default=os.getenv("ATW_LLM_MODEL",""))
    ap.add_argument("--out",type=Path)
    args = ap.parse_args()
    if args.out and args.out.exists():
        ap.error("Choose an unused output path for the new protocol.")
    base = os.getenv("ATW_LLM_BASE",ai.DEFAULT_BASE)
    model = args.model.strip()
    diagnostics = []
    if "ai" in args.require:
        try:
            host,port = ai.endpoint(base)
            available = [v["id"] for v in read_json(host,port,"/v1/models")["data"]]
            if not model and len(available)==1:
                model = available[0]
            if model not in available:
                raise ValueError("Pass --model with an exact ID from /v1/models. Available: "+", ".join(available)[:300])
        except (OSError,ValueError,TypeError,KeyError,http.client.HTTPException) as exc:
            diagnostics.append("LM Studio: "+str(exc))
            model = ""
    else:
        model = ""
    with tempfile.TemporaryDirectory(prefix="artifact_triage-accept-") as data:
        env = {**os.environ,"ATW_DATA":data,"ATW_POLICY":str(ROOT/"fixtures/demo-policy.json"),"ATW_LLM_MODEL":model}
        with socket.socket() as s:
            s.bind(("127.0.0.1",0))
            port = s.getsockname()[1]
        args_server=[sys.executable,str(ROOT/"scripts/serve.py"),"--port",str(port)]
        with tempfile.TemporaryFile(mode="w+") as log:
            proc=subprocess.Popen(args_server,cwd=ROOT,env=env,stdout=log,stderr=log)
            settings={}
            output=""
            try:
                for _ in range(120):
                    if proc.poll() is not None:
                        log.seek(0)
                        raise RuntimeError("Service stopped: "+log.read()[-500:])
                    try:
                        settings=read_json("127.0.0.1",port,"/api/settings")
                        break
                    except (OSError,http.client.HTTPException):
                        time.sleep(.15)
                else:
                    raise RuntimeError("Service did not respond before the deadline.")
                verify=[sys.executable,str(ROOT/"scripts/verify_local.py"),"--port",str(port),"--require",*args.require]
                result=subprocess.run(verify,cwd=ROOT,capture_output=True,text=True,timeout=1650)
                output=result.stdout
                if result.returncode:
                    diagnostics.append(result.stderr.strip()[-900:])
            except (OSError,RuntimeError,ValueError,subprocess.TimeoutExpired) as exc:
                diagnostics.append(str(exc)[:900])
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try: proc.wait(15)
                    except subprocess.TimeoutExpired: proc.kill(); proc.wait()
    status={"artifact_triage":VERSION,"ok":not diagnostics,"required":args.require,"model":model or None,
            "available":settings.get("sandbox",{}).get("raw",{}).get("available",{}),
            "diagnostics":diagnostics,"fixture_checks":output.splitlines()}
    if args.out:
        with args.out.open("x",encoding="utf-8") as handle:
            json.dump(status,handle,ensure_ascii=False,indent=2)
            handle.write("\n")
    print(json.dumps(status,ensure_ascii=False,indent=2))
    return int(bool(diagnostics))


if __name__ == "__main__":
    sys.exit(main())
