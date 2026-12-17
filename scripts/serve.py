"""Start the single-user service on IPv4 loopback."""
import argparse
from pathlib import Path
import sys
import uvicorn

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
if __name__=="__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--port",type=int,default=8765)
    args = p.parse_args()
    uvicorn.run("artifact_triage.app:app",host="127.0.0.1",port=args.port,workers=1,proxy_headers=False,server_header=False)
