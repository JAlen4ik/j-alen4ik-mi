"""Behavior, provenance and abstention through the normal upload and reanalysis paths."""
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile, ZIP_DEFLATED

from fastapi.testclient import TestClient
from artifact_triage import ai
from artifact_triage.app import create_app
from artifact_triage.report import markdown
from artifact_triage.worker.vba_source import decompress, Unsupported
from test_workbench import HEAD, wait

FIX = Path(__file__).resolve().parents[1]/"fixtures/behavior"
SCRIPT = b"# TRAINING ONLY. Prints a marker for a static analysis exercise.\r\nWrite-Output 'ATW_SYNTHETIC_RECORD_V1 - catalog case'\r\n"


def changed_word(filename, **parts):
    with ZipFile(FIX/filename) as old:
        return rebuild({name: parts.get(name, old.read(name)) for name in old.namelist()})


def rebuild(parts):
    out = BytesIO()
    with ZipFile(out, "w", compression=ZIP_DEFLATED) as z:
        for name, raw in parts.items():
            z.writestr(name,raw)
    return out.getvalue()


class Behavior(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        root = Path(cls.temp.name)
        pol = root/"policy.json"
        pol.write_text(json.dumps({"hashes":[{"sha256": sha256(SCRIPT).hexdigest(),"class":"known_bad",
                                              "source":"Учебный каталог для проверки хеша"}]}))
        env = patch.dict(os.environ, {"ATW_LLM_MODEL":""})
        env.start()
        cls.addClassCleanup(env.stop)
        cls.app = create_app(root/"db",pol)
        cls.client = TestClient(cls.app, base_url="http://127.0.0.1").__enter__()
        cls.addClassCleanup(cls.client.__exit__, None, None, None)

    def analyze(self, name, data):
        response = self.client.post("/api/samples", headers={**HEAD,"X-Sample-Name":name},content=data)
        self.assertIn(response.status_code, (200,202), response.text)
        r = wait(self.client,response.json()["id"])
        self.assertFalse(r["provenance"]["dynamic_execution"])
        self.assertEqual(r["file"]["sha256"],sha256(data).hexdigest())
        proof = {e["id"] for e in r["evidence"]}
        rows = [r["behavior"]["identity"], *r["behavior"]["observations"], *r["attack"]]
        for item in rows:
            self.assertTrue(item["evidence_ids"] and set(item["evidence_ids"]) <= proof)
        return r

    def test_catalog_ps1_has_literal_action_and_distinct_source_for_verdict(self):
        r = self.analyze("catalog-blocked.ps1",SCRIPT)
        self.assertEqual(r["verdict"]["label"], "Malicious")
        self.assertIn("Учебный каталог", r["behavior"]["basis"]["text"])
        self.assertEqual(r["behavior"]["basis"]["evidence_ids"],r["verdict"]["evidence_ids"])
        self.assertEqual(r["ai"]["status"], "skipped")
        self.assertFalse(r["attack"])
        observation, = r["behavior"]["observations"]
        self.assertIn("ATW_SYNTHETIC_RECORD_V1 - catalog case",observation["text"])
        proof, = [e for e in r["evidence"] if e["id"] in observation["evidence_ids"]]
        self.assertEqual(proof["value"]["line"],SCRIPT.decode().splitlines()[1])
        self.assertEqual(proof["where"],"line 2")
        self.assertNotIn(proof["id"],r["verdict"]["evidence_ids"])
        raw = self.client.get("/api/analyses/"+r["analysis_id"]+"/raw/structure").json()
        self.assertEqual(raw["findings"][0]["value"],proof["value"])
        supplied=ai.citation_packet(ai.select(r["evidence"]))
        self.assertIn(proof["id"],{v["id"] for v in supplied})

    def test_discovery_candidate_and_same_bytes_saved_as_text(self):
        data = (FIX/"process-inventory.ps1").read_bytes()
        text = self.analyze("inventory.txt",data)
        ps = self.analyze("inventory.ps1",data)
        self.assertNotEqual(text["analysis_id"],ps["analysis_id"])
        self.assertFalse(text["attack"])
        self.assertEqual(text["file"]["format"],"Text")
        self.assertEqual(ps["file"]["name"],"inventory.ps1")
        self.assertEqual(ps["verdict"]["label"],"Inconclusive")
        item, = ps["attack"]
        self.assertEqual((item["value"]["id"],item["basis"]),("T1057","static_source_candidate"))
        self.assertEqual(item["evidence_ids"],ps["behavior"]["observations"][0]["evidence_ids"])
        self.assertEqual(self.analyze("inventory.ps1",data)["analysis_id"],ps["analysis_id"])
        retry = self.client.post("/api/analyses/"+text["analysis_id"]+"/retry",headers=HEAD)
        self.assertEqual(wait(self.client,retry.json()["id"])["file"]["format"],"Text")

    def test_comments_strings_and_partial_programs_do_not_become_actions(self):
        for n, data in enumerate((
                "# Get-Process\nWrite-Output 'Get-Process'", "Write-Host \"Get-Process\"",
                '<#\nGet-Process\n#>', "$x = @'\nGet-Process\n'@", "# note\u0085Get-Process",
                "if ($false) {\nGet-Process\n}", "Write-Output 'text’\nGet-Process")):
            with self.subTest(data=data):
                r = self.analyze("strings"+str(n)+".ps1",data.encode())
                self.assertFalse(r["attack"])
        r = self.analyze("wide.ps1","Get-Process".encode("utf-16"))
        self.assertEqual(r["attack"][0]["value"]["id"],"T1057")

    def test_word_macro_uses_module_source_without_execution_or_automatic_attack(self):
        data=(FIX/"macro-notice.docm").read_bytes()
        r=self.analyze("renamed.docx",data)
        self.assertEqual(r["file"]["format"],"Word DOCM")
        self.assertEqual(r["verdict"]["label"],"Inconclusive")
        self.assertFalse(r["attack"])
        rec=next(e for e in r["evidence"] if e["kind"]=="source_statement" and e["value"]["operation"]=="vba_message")
        self.assertEqual(rec["value"]["procedure"],"ShowNotice")
        self.assertTrue(any(rec["id"] in row["evidence_ids"] and "it displays" in row["text"] for row in r["behavior"]["observations"]))
        raw=self.client.get("/api/analyses/"+r["analysis_id"]+"/raw/structure").json()
        self.assertIn(rec["value"]["line"],raw["modules"][0]["source"].splitlines())
        self.assertIn("MsgBox",markdown(r))

    def test_word_link_requires_an_external_relationship_used_in_main_document(self):
        data=(FIX/"linked-bulletin.docx").read_bytes()
        r=self.analyze("disguised.dat",data)
        i, = r["indicators"]
        self.assertEqual(i["value"],"https://bulletin.example.test/guide")
        self.assertEqual(i["level"],"candidate")
        self.assertEqual(r["file"]["format"],"Word DOCX")
        self.assertFalse(r["attack"])
        with ZipFile(BytesIO(data)) as z:
            doc=z.read("word/document.xml").replace(b'r:id="link1"',b'r:id="other"')
        modified=changed_word("linked-bulletin.docx",**{"word/document.xml":doc})
        miss=self.analyze("unlinked.docx",modified)
        self.assertFalse(miss["indicators"])
        self.assertTrue(any(s["id"]=="structure" and s["status"]=="partial" for s in miss["static_analysis"]))

    def test_macro_relationships_and_damaged_projects_remain_uncertain(self):
        data=changed_word("macro-notice.docm",**{"word/vbaProject.bin":b'Sub ShowNotice()\nMsgBox "fake"\nEnd Sub'})
        broken=self.analyze("damaged.docm",data)
        self.assertFalse(any(e["kind"]=="vba_module" for e in broken["evidence"]))
        self.assertTrue(any("limited" in x for x in broken["behavior"]["limits"]))
        self.assertFalse(broken["attack"])
        with ZipFile(FIX/"macro-notice.docm") as z:
            fmt=z.read("word/_rels/document.xml.rels").replace(b"relationships/vbaProject", b"relationships/other")
        unlinked=self.analyze("orphan.docm",changed_word("macro-notice.docm",**{"word/_rels/document.xml.rels":fmt}))
        self.assertTrue(any(e["kind"]=="vba_link" and e["value"]=="unlinked" for e in unlinked["evidence"]))
        self.assertFalse(any(e["kind"]=="source_statement" for e in unlinked["evidence"]))

    def test_word_metadata_limits_and_unrelated_archives(self):
        for i, metadata in enumerate((b'x'*(256*1024+1), '<!DOCTYPE Types [<!ENTITY test "value">]><Types/>'.encode('utf-16'))):
            r=self.analyze(f"malformed-{i}.docm",changed_word("macro-notice.docm",**{"[Content_Types].xml":metadata}))
            self.assertEqual(r["file"]["format"],"ZIP")
            self.assertFalse(r["attack"])
            self.assertFalse(any(e["kind"]=="vba_module" for e in r["evidence"]))
            self.assertEqual(r["static_analysis"][0]["status"],"partial")
        r=self.analyze("ordinary.docx",rebuild({"word/vbaProject.bin":b"not a Word package"}))
        self.assertEqual(r["file"]["format"],"ZIP")
        self.assertFalse(r["behavior"]["observations"])

    def test_archived_case_does_not_gain_new_source_evidence(self):
        r=self.analyze("archive-case.ps1",b"Write-Output 'archived test'")
        del r["behavior"]
        r["evidence"]=[e for e in r["evidence"] if e["kind"] not in ("source_statement","source_coverage")]
        r["provenance"]["app_version"]="0.2.5"
        self.app.state.engine.store.finish(r["analysis_id"],r)
        prior=self.client.get("/api/analyses/"+r["analysis_id"]+"/report").json()
        self.assertTrue(prior["behavior"]["archived"])
        self.assertFalse(prior["behavior"]["observations"])
        self.assertEqual(prior["provenance"]["app_version"],"0.2.5")

    def test_ovba_backreferences_raw_chunks_and_limits(self):
        stream=bytes.fromhex("01 04 b0 04 41 42 01 10")
        self.assertEqual(decompress(stream,6),b"ABABAB")
        self.assertEqual(decompress(b"\x01\xff\x3f"+b'q'*4096,4096),b'q'*4096)
        for value,limit in ((stream,5),(bytes.fromhex("01 02 b0 01 00 00"),100),(stream[:-1],20)):
            with self.assertRaises(Unsupported):decompress(value,limit)
