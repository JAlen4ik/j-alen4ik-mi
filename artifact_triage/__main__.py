"""Launch the local workbench or report the isolation probe."""
import argparse
import json
from pathlib import Path
import tempfile
import uvicorn

from . import VERSION
from .sandbox import run


def main(argv=None):
    parser=argparse.ArgumentParser(prog="atw",description=__doc__)
    parser.add_argument("--version",action="version",version=VERSION)
    modes=parser.add_subparsers(dest="command",required=True)
    serve=modes.add_parser("serve",help="Listen only on IPv4 loopback")
    serve.add_argument("--port",type=int,default=8765)
    modes.add_parser("doctor",help="Check the actual worker isolation and tool inventory")
    a=parser.parse_args(argv)
    if a.command=="doctor":
        with tempfile.TemporaryDirectory(prefix="atw-probe-") as directory:
            p=Path(directory)/"probe"
            p.write_bytes(b"ATW isolation probe")
            result=run("doctor",p)
        print(json.dumps(result,ensure_ascii=False,indent=2))
        return int(result["status"]!="ok")
    if not 1024 <= a.port <= 65535:
        parser.error("Use an unprivileged port between 1024 and 65535")
    uvicorn.run("artifact_triage.app:app",host="127.0.0.1",port=a.port,workers=1,proxy_headers=False,server_header=False)
    return 0


if __name__=="__main__":
    raise SystemExit(main())
