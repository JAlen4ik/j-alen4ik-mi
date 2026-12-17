import json
from pathlib import Path
import sys
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from artifact_triage.sandbox import run

if __name__=="__main__":
    with tempfile.NamedTemporaryFile() as f:
        f.write(b"ATW\n")
        f.flush()
        result = run("doctor",Path(f.name))
        print(json.dumps(result,ensure_ascii=False,indent=2))
        sys.exit(0 if result["status"]=="ok" else 1)
