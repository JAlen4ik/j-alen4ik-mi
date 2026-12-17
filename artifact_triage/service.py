import hashlib
import json
import os
from pathlib import Path
import stat
import threading
import time

from . import VERSION, ai
from .report import MAX_POLICY_BYTES, build, collect, validate_policy
from .jsonsafe import loads
from .sandbox import run, STAGES
from .storage import Store, now, ps_profile
from .worker.routing import route


DEFAULT_POLICY = Path(__file__).resolve().parents[1] / "config/policy.json"


class Engine:
    def __init__(self,root,policy_path=None):
        self.base = os.environ.get("ATW_LLM_BASE",ai.DEFAULT_BASE)
        self.model = os.environ.get("ATW_LLM_MODEL","").strip()
        if self.model:
            ai.endpoint(self.base)
        if policy_path:
            self.policy_path = Path(policy_path).expanduser().resolve()
        else:
            self.policy_path = DEFAULT_POLICY if DEFAULT_POLICY.exists() else None
        try:
            document = {}
            if self.policy_path:
                with self.policy_path.open("rb") as handle:
                    raw = handle.read(MAX_POLICY_BYTES + 1)
                if len(raw) > MAX_POLICY_BYTES:
                    raise ValueError("Policy exceeds size limit")
                document = loads(raw.decode("utf-8-sig"))
            self.policy = validate_policy(document)
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
            raise RuntimeError(f"Invalid catalogue {self.policy_path} — {exc}") from exc
        # Keep the same fingerprint for the built-in and configured empty catalogs.
        if not any(self.policy.values()):
            self.policy = {}
        self.policy_hash = hashlib.sha256(json.dumps(self.policy,sort_keys=True).encode()).hexdigest()
        records = self.policy.get("hashes", [])
        trusted = {row["sha256"] for row in records if row["class"] == "known_good"}
        malicious = {row["sha256"] for row in records if row["class"] == "known_bad"}
        self.catalog = {"path": str(self.policy_path) if self.policy_path else None,
                        "known_good": len(trusted), "known_bad": len(malicious),
                        "conflicts": len(trusted & malicious)}
        self.store = Store(root)
        probe = self.store.tmp/"isolation-probe"
        try:
            if probe.is_symlink():
                raise RuntimeError("Unexpected link in place of the isolation probe.")
            probe.write_bytes(b"ATW isolation probe\n")
            self.check = run("doctor",probe)
        except Exception:
            self.store.close()
            raise
        finally:
            probe.unlink(missing_ok=True)
        inventory = self.check.get("raw", {})
        self.analysis_profile = ai.digest({"app_version": VERSION, "policy_sha256": self.policy_hash,
            "model": self.model or None, "endpoint": self.base if self.model else None,
            "contract_sha256": ai.contract_digest(), "tool_versions": inventory.get("versions", {}),
            "tools_available": inventory.get("available", {}), "isolation_profile": inventory.get("isolation_profile"), "ruleset": inventory.get("ruleset", {})})
        self.stop = threading.Event()
        self.wake = threading.Event()
        self.thread = threading.Thread(target=self.work,name="artifact_triage-worker",daemon=True)
        self.thread.start()

    def close(self):
        self.stop.set()
        self.wake.set()
        self.thread.join()
        self.store.close()

    def work(self):
        if self.check["status"]!="ok":
            return
        while not self.stop.is_set():
            job = self.store.claim(self.analysis_profile)
            if not job:
                self.wake.wait(.5)
                self.wake.clear()
                continue
            rid, sample = job
            try:
                stages = {}
                fmt = None
                blob = self.store.blobs/sample["sha256"]
                saved=blob.lstat()
                if not stat.S_ISREG(saved.st_mode) or saved.st_size!=sample["size"] or saved.st_size>12*1024*1024:
                    raise RuntimeError("Stored object no longer matches its intake record.")
                with blob.open("rb") as handle:
                    if hashlib.file_digest(handle,"sha256").hexdigest()!=sample["sha256"]:
                        raise RuntimeError("SHA-256 of the stored object has changed. Analysis stopped.")
                ps_hint = ps_profile(sample["name"])
                for key in STAGES:
                    if self.stop.is_set():
                        return  # Restart requeues this run atomically.
                    decision = route(key, fmt, self.check["raw"]["available"])
                    if decision:
                        status, reason = decision
                        data = {"status":status, "message":reason, "elapsed_ms":0, "facts":[],
                                "raw":{"decision":"routing", "format":fmt}, "worker_started":False}
                    else:
                        self.store.stage(rid,key,"running")
                        data = run(key, blob, powershell=ps_hint)
                    if key == "identify":
                        fmt = next((f["value"] for f in data["facts"] if f["kind"] == "format"), None)
                        if data["status"] in ("ok", "partial") and isinstance(fmt, str):
                            scope = "Static analysis only. Sample was never launched."
                            if fmt in ("ZIP","Archive"):
                                scope += " General archive attachment contents were not inspected."
                            data["raw"]["analysis_scope"] = scope
                            data["facts"].append({"kind":"analysis_scope","value":scope,"where":"raw.identify.analysis_scope",
                                                  "note":"Scope of the current ATW profile."})
                    self.store.stage(rid,key,data["status"],data["message"],data["elapsed_ms"],data["raw"])
                    stages[key] = data
                    if key == "identify":
                        if data["status"] not in ("ok", "partial") or not isinstance(fmt, str):
                            raise RuntimeError("Identification did not complete. "+data["message"])
                ev = collect(sample,stages,self.policy)
                self.store.stage(rid,"ai","running")
                start = time.monotonic()
                result = ai.analyze(ev,self.base,self.model)
                result["elapsed_ms"] = round((time.monotonic()-start)*1000)
                self.store.stage(rid,"ai",result["status"],result["message"],result["elapsed_ms"],result["raw"])
                report = build(rid,sample,ev,stages,result,self.policy)
                report["generated_at"] = now()
                report["provenance"].update(app_version=VERSION,policy_sha256=self.policy_hash,model=self.model or None,
                                            base_tool_versions=self.check["raw"].get("versions",{}), analysis_profile=self.analysis_profile, isolation_profile=self.check["raw"].get("isolation_profile"))
                self.store.finish(rid,report)
            except Exception as exc:
                self.store.finish(rid,error=type(exc).__name__+": "+str(exc)[:650])
