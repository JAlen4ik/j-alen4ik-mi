"""Public-candidate regression tests with synthetic inputs only."""
import hashlib
import json
import os
from pathlib import Path
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient

from artifact_triage import ai
from artifact_triage.app import create_app
from artifact_triage.jsonsafe import loads
from artifact_triage.report import build, collect, validate_policy
from artifact_triage.sandbox import argv, isolation_profile, run
from artifact_triage.storage import Store
from artifact_triage.worker.word_package import xml_part
from defusedxml.common import DTDForbidden
from io import BytesIO
from zipfile import ZipFile
from test_workbench import FIX, HEAD, OFF, SAMPLE, wait


class BoundaryTests(unittest.TestCase):
    def test_strict_json(self):
        for data in ('{"a":1,"a":2}', '{"a":NaN}', '{"a":1e309}', '"\\ud800"', '['*1000+'0'+']'*1000):
            with self.subTest(data=data[:24]), self.assertRaises(ValueError):
                loads(data)
        self.assertEqual(loads('{"count":2,"items":["ok"]}'),{"count":2,"items":["ok"]})

    def test_reject_nonconforming_stage_value(self):
        for fact in ({"kind":"format","where":"x","value":[]},
                     {"kind":"entropy","where":"x","value":99}):
            data=json.dumps({"status":"ok","message":"","facts":[fact],"raw":{}})
            with patch("artifact_triage.sandbox.argv", return_value=["/usr/bin/printf","%s",data]):
                result=run("identify",FIX/"opaque.bin")
                self.assertEqual(result["status"],"error")
                self.assertEqual(result["facts"],[])

    def test_reject_failed_stage_with_facts(self):
        data=json.dumps({"status":"error","message":"broken","facts":[{"kind":"format","value":"PE","where":"x"}],"raw":{}})
        with patch("artifact_triage.sandbox.argv",return_value=["/usr/bin/printf","%s",data]):
            r=run("identify",FIX/"opaque.bin")
            self.assertEqual(r["status"],"error")
            self.assertEqual(r["facts"],[])

    def test_build_requires_identified_pe(self):
        stages={"structure":{"status":"ok","message":"","facts":[
            {"kind":"import","value":name,"where":"IAT"} for name in ("WriteProcessMemory","CreateRemoteThread")]}}
        result=build("case",SAMPLE,collect(SAMPLE,stages,{}),stages,OFF,{})
        self.assertEqual(result["verdict"]["label"],"Inconclusive")

    def test_policy_rejects_wrong_shapes_and_types(self):
        for policy in ({"hashes":{}},{"indicators":{}},{"hashes":[None]},
                       {"hashes":[{"sha256":"a"*64,"class":"known_good","source":" "}]},
                       {"indicators":[{"type":"url","value":["x"],"source":"x"}]}):
            with self.subTest(policy=policy), self.assertRaises(ValueError):
                validate_policy(policy)
        self.assertEqual(validate_policy({"hashes":[]}),{"hashes":[]})

    def test_dtd_rejected(self):
        buffer=BytesIO()
        with ZipFile(buffer,"w") as z:
            z.writestr("valid.xml", b"<root>constant</root>")
            z.writestr("part.xml",'<!DOCTYPE root [<!ENTITY t "constant">]><root>&t;</root>')
        with ZipFile(buffer) as z:
            self.assertEqual(xml_part(z, "valid.xml").text, "constant")
            with self.assertRaises(DTDForbidden):
                xml_part(z, "part.xml")

    def test_strict_isolation_is_default_and_no_fallback(self):
        with patch.dict(os.environ,{"ATW_ISOLATION_PROFILE":"netns"}):
            args=argv("identify",FIX/"opaque.bin",4)
            self.assertIn("--unshare-net",args)
            self.assertIn("--disable-userns",args)
        with patch.dict(os.environ,{"ATW_ISOLATION_PROFILE":"seccomp"}):
            self.assertNotIn("--unshare-net",argv("identify",FIX/"opaque.bin",4))
        with patch.dict(os.environ,{"ATW_ISOLATION_PROFILE":"invalid"}):
            with self.assertRaises(ValueError):
                isolation_profile()

    def test_model_absolute_timeout_limits_slow_responses(self):
        class Slow(BaseHTTPRequestHandler):
            def log_message(self,*args):
                pass
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                self.send_response(200)
                self.send_header("Content-Type","application/json")
                self.send_header("Content-Length","200")
                self.end_headers()
                try:
                    for _ in range(200):
                        self.wfile.write(b" ")
                        self.wfile.flush()
                        time.sleep(.025)
                except OSError:
                    pass
        server=ThreadingHTTPServer(("127.0.0.1",0),Slow)
        server.daemon_threads=True
        handler=threading.Thread(target=server.serve_forever,daemon=True)
        handler.start()
        try:
            t=time.monotonic()
            result=ai.analyze_packet([{"id":"E-1","kind":"format","value":"PE"}],
                                     f"http://127.0.0.1:{server.server_port}/v1","test",timeout=.25)
            self.assertEqual(result["status"],"error")
            self.assertLess(time.monotonic()-t,2)
        finally:
            server.shutdown()
            server.server_close()
            handler.join()

    def test_model_json_and_english_factuality_gate(self):
        record={"id":"E-1","kind":"format","value":"PE"}
        accepted,rejected=ai.validate_claims([ai.Claim(evidence_id="E-1",quote="PE",analyst_note="This file executed.")],[record])
        self.assertFalse(accepted)
        self.assertTrue(rejected)
        with self.assertRaises(ValueError):
            ai.validate_choices('{"claims":[],"claims":[]}',{},[record])


class ProfileCache(unittest.TestCase):
    def test_policy_change_invalidates_duplicate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            p=root/"policy.json"
            p.write_text('{"hashes":[],"indicators":[]}')
            data=b"Ordinary synthetic text for a cache regression."
            digest=hashlib.sha256(data).hexdigest()
            def submit():
                with TestClient(create_app(root/"cases",p),base_url="http://127.0.0.1") as client:
                    result=client.post("/api/samples",headers={**HEAD,"X-Sample-Name":"sample.txt"},content=data)
                    self.assertIn(result.status_code,(200,202),result.text)
                    job=result.json()
                    return job,wait(client,job["id"])
            with patch.dict(os.environ,{"ATW_LLM_MODEL":""}):
                first,one=submit()
                self.assertEqual(one["verdict"]["label"],"Inconclusive")
                same,reused=submit()
                self.assertTrue(same["duplicate"])
                self.assertEqual(same["id"],first["id"])
                p.write_text(json.dumps({"hashes":[{"sha256":digest,"class":"known_good","source":"Synthetic approved QA reference"}],"indicators":[]}))
                second,two=submit()
                self.assertFalse(second["duplicate"])
                self.assertNotEqual(second["id"],first["id"])
                self.assertEqual(two["verdict"]["label"],"Likely Benign")
                self.assertNotEqual(one["provenance"]["analysis_profile"],two["provenance"]["analysis_profile"])

    def test_store_profile_is_part_of_dedup(self):
        with tempfile.TemporaryDirectory() as tmp:
            store=Store(tmp)
            try:
                data=b"qa"
                hashes={k:hashlib.new(k,data).hexdigest() for k in ("md5","sha1","sha256")}
                def submit(profile):
                    p=store.tmp/"fixture"
                    p.write_bytes(data)
                    result=store.ingest(p,hashes,len(data),"qa.txt",profile)
                    p.unlink(missing_ok=True)
                    return result
                a,x=submit("one")
                b,y=submit("two")
                c,z=submit("one")
                self.assertEqual(a,c)
                self.assertFalse(x or y)
                self.assertTrue(z)
                self.assertNotEqual(a,b)
            finally:
                store.close()


if __name__=="__main__":
    unittest.main()
