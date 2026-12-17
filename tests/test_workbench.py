from concurrent.futures import ThreadPoolExecutor
import hashlib
import http.server
import json
import os
from pathlib import Path
import resource
import socket
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from pydantic import ValidationError
from artifact_triage import ai
from artifact_triage.app import create_app, safe_name, MAX
from artifact_triage.report import build, collect, validate_policy, markdown
from artifact_triage.sandbox import LIMITS, argv, run
from artifact_triage.storage import Store

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT/"fixtures/samples"
EXP = json.loads((ROOT/"fixtures/expected.json").read_text())
HEAD = {"X-ATW-Request":"1","Content-Type":"application/octet-stream"}
OFF = {"status":"skipped","message":"off","claims":[],"rejected":[]}
SAMPLE = {"md5":"a"*32,"sha1":"b"*40,"sha256":"c"*64,"size":100,"name":"fixture"}


def wait(c,rid):
    limit = time.monotonic()+500
    while time.monotonic()<limit:
        r = c.get("/api/analyses/"+rid).json()
        if r["status"]=="failed":
            raise AssertionError(r["error"])
        if r["status"]=="done":
            return c.get("/api/analyses/"+rid+"/report").json()
        time.sleep(.07)
    raise AssertionError("job timed out")


class Isolation(unittest.TestCase):
    def test_open_file_limit_is_scoped_to_ghidra_and_respects_inherited_hard_limit(self):
        for hard_limit, expected in ((16384, 4096), (512, 512), (resource.RLIM_INFINITY, 4096)):
            with self.subTest(hard_limit=hard_limit), patch("artifact_triage.sandbox.resource.getrlimit", return_value=(128, hard_limit)):
                for stage in LIMITS:
                    args = argv(stage, FIX / "opaque.bin", 3)
                    caps = [arg for arg in args if arg.startswith("--nofile=")]
                    self.assertEqual(caps, [f"--nofile={expected if stage == 'ghidra' else 128}"], stage)

    def test_sandbox_probes(self):
        r = run("doctor",FIX/"opaque.bin")
        self.assertEqual(r["status"],"ok",r)
        self.assertTrue(r["raw"]["socket_blocked"])
        self.assertTrue(r["raw"]["sample_read_only"])
        self.assertEqual(int(r["raw"]["cap_eff"],16),0)

    def test_missing_sandbox_fails_closed(self):
        with patch("artifact_triage.sandbox.shutil.which",return_value=None):
            r = run("identify",FIX/"opaque.bin")
        self.assertEqual(r["status"],"error")
        self.assertFalse(r["facts"])
        self.assertFalse(r["worker_started"])

    def test_wall_timeout_kills_worker(self):
        with patch("artifact_triage.sandbox.argv",return_value=["/usr/bin/sleep","12"]),patch.dict("artifact_triage.sandbox.LIMITS",{"doctor":-2}):
            start=time.monotonic()
            self.assertEqual(run("doctor",FIX/"opaque.bin")["status"],"error")
            self.assertLess(time.monotonic()-start,5)

    def test_reject_cross_stage_facts(self):
        forged=json.dumps({"facts":[{"kind":"hash_policy","value":"known_bad","where":"spoof"}],"status":"ok","message":"","raw":{}})
        with patch("artifact_triage.sandbox.argv",return_value=["/usr/bin/printf","%s",forged]):
            self.assertEqual(run("identify",FIX/"opaque.bin")["status"],"error")


class Policy(unittest.TestCase):
    def mk(self,classes,extra=None):
        pol = {"hashes":[{"sha256":SAMPLE["sha256"],"class":q,"source":"training only"} for q in classes]}
        st = {"identify":{"status":"ok","message":"","facts":[{"kind":"format","value":"PE","where":"test"}]}, "structure":{"status":"ok","message":"","facts":extra or []}}
        return build("case",SAMPLE,collect(SAMPLE,st,pol),st,OFF,pol)

    def test_hash_classes_and_conflict(self):
        for arr,ver in [([],"Inconclusive"),(["known_good"],"Likely Benign"),(["known_bad"],"Malicious"),(["known_bad","known_good"],"Inconclusive")]:
            with self.subTest(arr=arr):
                r=self.mk(arr)
                self.assertEqual(r["verdict"]["label"],ver)
                if arr:self.assertGreaterEqual(len(r["verdict"]["evidence_ids"]),2)

    def test_api_pair_requires_two_imports(self):
        fs=[{"kind":"import","value":v,"where":"IAT"} for v in ("WriteProcessMemory","CreateRemoteThread")]
        self.assertEqual(self.mk([],fs[:1])["verdict"]["label"],"Inconclusive")
        self.assertEqual(self.mk([],fs)["verdict"]["label"],"Suspicious")

    def test_untrusted_policy_fact_has_no_authority(self):
        r=self.mk([],[{"kind":"hash_policy","value":"known_bad","where":"spoof"}])
        self.assertEqual(r["verdict"]["label"],"Inconclusive")

    def test_indicators_require_independent_intel(self):
        st={"strings":{"status":"ok","message":"","facts":[{"kind":"artifact:ip","value":"192.0.2.1","where":"0x4"}]}}
        for pol,expected in [({},"candidate"),({"indicators":[{"type":"ip","value":"192.0.2.1","source":"training review"}]},"confirmed_by_local_intel")]:
            r=build("case",SAMPLE,collect(SAMPLE,st,pol),st,OFF,pol)
            self.assertEqual(r["indicators"][0]["level"],expected)
            self.assertEqual(r["verdict"]["label"],"Inconclusive")

    def test_policy_format(self):
        with self.assertRaises(ValueError):validate_policy({"hashes":[{"sha256":"12","class":"known_good","source":"?"}]})

    def test_markdown_escapes_active_content(self):
        r = self.mk([])
        r["executive_summary"]="<img src=x> [x](https://example.test)"
        md=markdown(r)
        self.assertNotIn("<img",md)
        self.assertNotIn("](https://",md)
        self.assertEqual(sum(line.startswith("## ") for line in md.splitlines()),14)


class ModelContract(unittest.TestCase):
    def test_valid_and_rejected_links(self):
        evidence=[{"id":"E-0001","kind":"format","value":"PE"},
                  {"id":"E-0002","kind":"format","value":"ELF"},
                  {"id":"E-0003","kind":"section","value":".text"}]
        def item(eid,quote):
            return {"evidence_id":eid,"quote":quote,"analyst_note":"Проверить источник."}
        a,b=ai.validate(json.dumps({"claims":[item("E-0001","PE"),item("E-9999","PE"),
                    item("E-0001","ELF"),item("E-0003",".text")]}),evidence)
        self.assertEqual((len(a),len(b)),(1,3))
        self.assertEqual(a[0]["evidence_ids"],["E-0001"])
        self.assertEqual(a[0]["support"],[{"evidence_id":"E-0001","quote":"PE"}])
        self.assertEqual(a[0]["interpretation"],"file_identity")
        self.assertEqual(a[0]["status"],"hypothesis_requires_review")

    def test_forbid_commands_and_extra_fields(self):
        with self.assertRaises(ValidationError):ai.validate('{"claims":[],"execute":"anything"}',[])
        extra = {"citation_id":"E-1.1", "quote":"rewritten", "analyst_note":"note"}
        with self.assertRaises(ValidationError):
            ai.validate_choices(json.dumps({"claims":[extra]}), {}, [])

    def test_endpoint_scope_and_proxies(self):
        self.assertEqual(ai.endpoint("http://localhost:1234/v1"),("127.0.0.1",1234))
        for url in ("http://example.test/v1","https://127.0.0.1/v1","http://127.0.0.1@8.8.8.8/v1","http://10.0.0.1/v1","http://169.254.169.254/v1"):
            with self.assertRaises(ValueError):ai.endpoint(url)
        with patch.dict(os.environ,{"ATW_LLM_PRIVATE_HOST":"10.0.0.1"}):
            self.assertEqual(ai.endpoint("http://10.0.0.1/v1"),("10.0.0.1",80))

    def test_local_http_protocol_not_model_quality(self):
        received=[]
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def do_POST(self):
                received.append((self.path,json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
                content=json.dumps({"claims":[{"citation_id":"E-0001.1","analyst_note":"Проверить заголовок."}]})
                data=json.dumps({"choices":[{"message":{"content":content}}]}).encode()
                self.send_response(200);self.send_header("Content-Length",str(len(data)));self.end_headers();self.wfile.write(data)
        with http.server.HTTPServer(("127.0.0.1",0),Handler) as server:
            t=threading.Thread(target=server.handle_request);t.start()
            res=ai.analyze([{"id":"E-0001","kind":"format","value":"PE","where":"header"}],"http://127.0.0.1:%d/v1"%server.server_port,"contract-fixture",3)
            t.join(4)
        self.assertEqual(res["status"],"ok")
        route,body=received[0]
        self.assertEqual(route,"/v1/chat/completions")
        self.assertEqual(body["response_format"]["type"],"json_schema")
        fields=body["response_format"]["json_schema"]["schema"]["$defs"]["CitationChoice"]["properties"]
        self.assertEqual(set(fields),{"citation_id","analyst_note"})
        self.assertEqual(fields["citation_id"]["enum"],["E-0001.1"])
        self.assertEqual(json.loads(body["messages"][1]["content"])["evidence"],res["raw"]["citation_packet"])
        self.assertEqual(res["claims"][0]["support"],[{"evidence_id":"E-0001","quote":"PE"}])
        self.assertNotIn("tools",body)

    def test_disabled_and_failed_model(self):
        evidence=[{"id":"E-0001","kind":"format","value":"PE","where":"header"}]
        self.assertEqual(ai.analyze(evidence,ai.DEFAULT_BASE,"")["status"],"skipped")
        with patch("artifact_triage.ai.http.client.HTTPConnection.request",side_effect=ConnectionRefusedError()):
            self.assertEqual(ai.analyze(evidence,ai.DEFAULT_BASE,"test")["status"],"error")


class Api(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir=tempfile.TemporaryDirectory()
        cls.env=patch.dict(os.environ,{"ATW_LLM_MODEL":""}); cls.env.start()
        cls.app=create_app(cls.dir.name,ROOT/"fixtures/demo-policy.json")
        cls.c=TestClient(cls.app,base_url="http://127.0.0.1")
        cls.c.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.c.__exit__(None,None,None);cls.dir.cleanup();cls.env.stop()

    def submit(self,name):
        p=FIX/name
        r=self.c.post("/api/samples",headers={**HEAD,"X-Sample-Name":name},content=p.read_bytes())
        self.assertIn(r.status_code,(200,202),r.text)
        return r.json()["id"]

    def test_boundary(self):
        for headers,code in [({"Host":"example.test"},400),({"Origin":"https://example.test",**HEAD},403),({},403),
                             ({"X-ATW-Request":"1","Content-Type":"text/plain"},415)]:
            self.assertEqual(self.c.post("/api/samples",headers=headers,content=b"x").status_code,code)
        self.assertEqual(self.c.post("/api/samples",headers=HEAD,content=b"").status_code,422)
        self.assertEqual(self.c.post("/api/samples",headers=HEAD,content=b"0"*(MAX+1)).status_code,413)
        self.assertEqual(self.c.get("/api/analyses/no-such-id").status_code,404)
        self.assertEqual(safe_name("../../A%5c..%5c%3cscript%3e.exe"),"_script_.exe")

    def test_record_and_all_exports(self):
        rid=self.submit("training-record.txt")
        r=wait(self.c,rid)
        pairs={(i["type"],i["value"]) for i in r["indicators"]}
        expected={(t,v) for t,vals in EXP["training_record"].items() for v in vals}
        self.assertEqual(pairs,expected)
        data=(FIX/"training-record.txt").read_bytes()
        for i in r["indicators"]:
            offset=int(i["location"].split()[0],16)
            self.assertTrue(data[offset:].startswith(i["value"].encode()))
        path="/api/analyses/"+rid
        raw=self.c.get(path+"/raw/strings").json()
        self.assertTrue(raw["strings"])
        self.assertEqual(r["file"]["sha256"],hashlib.sha256(data).hexdigest())
        self.assertEqual(r["verdict"]["label"],"Inconclusive")
        self.assertIn("raw_outputs",self.c.get(path+"/report?include_raw=true").json())
        self.assertTrue(self.c.get(path+"/report?format=pdf").content.startswith(b"%PDF"))
        self.assertIn("Technical evidence",self.c.get(path+"/report?format=md").text)
        self.assertEqual(self.c.get(path+"/report?format=doc").status_code,400)
        self.assertEqual(self.c.get("/samples/"+r["file"]["sha256"]).status_code,404)

    def test_elf_reference_functions(self):
        r=wait(self.c,self.submit("notice-elf.bin"))
        fs={x["value"]["name"]:x["value"].get("calls",[]) for x in r["reverse_engineering"]["functions"] if x["kind"]=="assembly_function"}
        for name,target in EXP["elf_direct_call"].items():
            self.assertTrue(any(t.split("@")[0]==target for t in fs[name]),fs)
        self.assertTrue(any(e["kind"]=="import" and e["value"]=="puts" for e in r["evidence"]))

    def test_pe_structure_and_triage(self):
        for name,ver in [("ledger-pe.bin","Inconclusive"),("wx-layout-pe.bin","Suspicious")]:
            r=wait(self.c,self.submit(name))
            self.assertEqual(r["verdict"]["label"],ver)
            self.assertTrue(any(e["kind"]=="export" and e["value"]==EXP["pe_export"] for e in r["evidence"]))
            self.assertTrue(any(e["kind"]=="signature" and e["value"]=="absent" for e in r["evidence"]))

    def test_unknown_archive_and_text(self):
        for name,fmt in [("opaque.bin","Unknown"),("training-archive.zip","ZIP"),("truncated-header.bin","MZ / unverified PE"),("prompt-note.txt","Text")]:
            r=wait(self.c,self.submit(name))
            self.assertEqual(r["verdict"]["label"],"Inconclusive")
            self.assertEqual(r["file"]["format"],fmt)
            if fmt=="ZIP":
                self.assertFalse(r["indicators"])
                self.assertEqual(r["static_analysis"][1]["status"],"skipped")
                self.assertFalse(any(Path(self.dir.name).rglob("training-marker.txt")))

    def test_utf16_offsets(self):
        r=wait(self.c,self.submit("wide-record.bin"))
        i=next(i for i in r["indicators"] if i["type"]=="url")
        self.assertEqual(i["value"],"https://wide.example.test/check")
        self.assertEqual(i["location"],"0xa / utf-16le")

    def test_concurrent_dedup_and_retry(self):
        with ThreadPoolExecutor(max_workers=2) as pool:
            ids=list(pool.map(self.submit,["known-reference.txt"]*2))
        self.assertEqual(ids[0],ids[1])
        r=wait(self.c,ids[0]); self.assertEqual(r["verdict"]["label"],"Likely Benign")
        a=self.c.post("/api/analyses/"+ids[0]+"/retry",headers=HEAD).json()
        self.assertNotEqual(a["id"],ids[0])
        again=self.c.post("/api/analyses/"+ids[0]+"/retry",headers=HEAD).json()
        self.assertEqual(again["id"],a["id"])
        wait(self.c,a["id"])
        self.assertEqual(len([j for j in self.c.get("/api/analyses").json() if j["sha256"]==r["file"]["sha256"]]),2)


class Recovery(unittest.TestCase):
    def test_default_catalog_and_reanalysis_of_saved_case(self):
        data = (FIX/"ledger-pe.bin").read_bytes()
        sha = hashlib.sha256(data).hexdigest()
        headers = {**HEAD, "X-Sample-Name": "ledger-pe.bin"}
        with tempfile.TemporaryDirectory() as tmp:
            policy = Path(tmp)/"policy.json"
            cases = Path(tmp)/"data"
            policy.write_text('{"hashes": [], "indicators": []}', encoding="utf-8")
            with patch("artifact_triage.service.DEFAULT_POLICY", policy), patch.dict(os.environ, {"ATW_POLICY":"", "ATW_LLM_MODEL":""}):
                app = create_app(cases)
                with TestClient(app, base_url="http://127.0.0.1") as c:
                    rid = c.post("/api/samples", headers=headers, content=data).json()["id"]
                    before = wait(c, rid)
                    self.assertEqual(before["verdict"]["label"], "Inconclusive")
                    checks = {row["label"]:row for row in before["verdict"]["checks"]}
                    self.assertIn("The catalogue is empty", checks["SHA-256 comparison"]["detail"])
                    self.assertIn("Exports in the sample — 2", checks["Structure PE"]["detail"])
                    self.assertEqual(before["provenance"]["policy_sha256"], hashlib.sha256(b"{}").hexdigest())
                    del before["verdict"]["checks"]
                    app.state.engine.store.finish(rid, before)

                source = "Проверенная контрольная копия"
                policy.write_text(json.dumps({"hashes":[{"sha256":sha,"class":"known_good","source":source}]}),
                                  encoding="utf-8")
                with TestClient(create_app(cases), base_url="http://127.0.0.1") as c:
                    active = c.get("/api/settings").json()
                    self.assertEqual(active["catalog"], {"path":str(policy), "known_good":1, "known_bad":0, "conflicts":0})
                    submitted=c.post("/api/samples", headers=headers, content=data).json()
                    self.assertFalse(submitted["duplicate"])
                    self.assertNotEqual(submitted["id"],rid)
                    current=wait(c,submitted["id"])
                    self.assertEqual(current["verdict"]["label"],"Likely Benign")
                    saved = wait(c, rid)
                    self.assertEqual(saved["verdict"]["label"], "Inconclusive")
                    self.assertNotEqual(saved["provenance"]["policy_sha256"], active["policy_sha256"])
                    self.assertIn("No exact catalogue matches", saved["verdict"]["checks"][0]["detail"])
                    new = c.post(f"/api/analyses/{rid}/retry", headers=HEAD).json()["id"]
                    latest = wait(c, new)
                    self.assertNotEqual(new, rid)
                    self.assertEqual(latest["verdict"]["label"], "Likely Benign")
                    self.assertTrue(any(e["kind"] == "hash_policy" and e["where"] == source for e in latest["evidence"]))

    def test_restart_preserves_job_and_resets_stages(self):
        with tempfile.TemporaryDirectory() as tmp:
            st=Store(tmp)
            f=Path(tmp)/"staging/upload-a";f.write_bytes(b"r")
            hashes={k:hashlib.new(k,b"r").hexdigest() for k in ("md5","sha1","sha256")}
            rid,_=st.ingest(f,hashes,1,"r")
            st.claim();st.stage(rid,"identify","running");st.close()
            st=Store(tmp)
            try:
                r=st.rows(rid);self.assertEqual(r["status"],"queued")
                self.assertTrue(all(s["status"]=="pending" for s in r["stages"]))
                self.assertEqual(st.claim()[0],rid)
                self.assertEqual((st.blobs/hashes["sha256"]).read_bytes(),b"r")
            finally:st.close()
