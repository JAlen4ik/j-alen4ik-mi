"""Regression tests for 0.2.7. No sample is ever executed."""
import hashlib
from io import BytesIO
import os
from pathlib import Path
import shutil
import tempfile
import time
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from fastapi.testclient import TestClient
from reportlab.pdfgen.canvas import Canvas

from artifact_triage import ai
from artifact_triage.app import create_app
from artifact_triage.report import build, collect, markdown
from artifact_triage.sandbox import run
from artifact_triage.storage import Store
from artifact_triage.worker.documents import zip_catalog
from artifact_triage.worker.source_actions import powershell
from artifact_triage.worker.static_tools import base, fact, strings
from artifact_triage.worker.yara_scan import inventory, parse, scan
from scripts.check_rules import run_cases
from scripts.quality_check import proof

SAMPLE = dict(md5="a"*32,sha1="b"*40,sha256="c"*64,name="service.exe",size=1)
OFF = dict(status="skipped",message="off",claims=[],rejected=[])
HEAD = {"X-ATW-Request":"1","Content-Type":"application/octet-stream"}


def case(fmt="PE",structure=(),identify=(),trusted=False,**other):
    policy={"hashes":[dict(sha256=SAMPLE["sha256"],source="QA",**{"class":"known_good"})] if trusted else []}
    stages={"identify":base("ok",facts=[fact("format",fmt,"bytes"),*identify]),
            "structure":base("ok",facts=list(structure)),**other}
    result=build("case",SAMPLE,collect(SAMPLE,stages,policy),stages,OFF,policy)
    proof(result)
    return result


def roles(r):
    return [e for e in r["behavior"]["purpose"] if e["source"]=="Possible role"]


class Roles(unittest.TestCase):
    def test_two_service_imports_not_name(self):
        fs=[fact("import",api,"iat") for api in ("StartServiceCtrlDispatcherW","SetServiceStatus")]
        self.assertFalse(roles(case()))
        self.assertFalse(roles(case(structure=fs[:1])))
        r=case(structure=fs)
        self.assertIn("service dispatcher",roles(r)[0]["text"])
        self.assertEqual(len(roles(r)[0]["evidence_ids"]),2)
        self.assertEqual(r["verdict"]["label"],"Inconclusive")
        self.assertIn("service dispatcher",markdown(r))

    def test_metadata_not_trust(self):
        r=case(structure=[fact("pe_version",{"ProductName":"Service","CompanyName":"QA"},"VersionInfo")])
        self.assertFalse(roles(r))
        self.assertEqual(r["behavior"]["purpose"][0]["source"],"Self-reported metadata")
        self.assertEqual(r["verdict"]["rule"],"unknown")

    def test_elf_imports_require_each_group(self):
        fs=[fact("import",v,"symtab") for v in ("bind","listen","accept4")]
        self.assertTrue(roles(case("ELF",fs)))
        self.assertFalse(roles(case("ELF",fs[1:])))
        self.assertFalse(roles(case("PE",fs)))

    def test_help_is_only_a_quote(self):
        data=b"\0Usage: utility [file]\n"
        s=strings(data,"ELF")
        r=case("ELF",strings=s)
        self.assertFalse(roles(r))
        self.assertEqual(r["behavior"]["purpose"][0]["source"],"Self-reported metadata")
        self.assertEqual(s["raw"]["usage"][0]["offset"],1)
        self.assertFalse(strings(data,"PDF")["raw"]["usage"])

    def test_format_is_required_for_pe_findings(self):
        fs=[fact("import",api,"iat") for api in ("WriteProcessMemory","CreateRemoteThread")]
        self.assertEqual(case("Unknown",fs)["verdict"]["rule"],"unknown")
        self.assertEqual(case("PE",fs)["verdict"]["rule"],"imports")
        self.assertEqual(case("PE",fs,trusted=True)["verdict"]["rule"],"trusted_review")

    def test_code_vs_comment(self):
        for data,expected in [(b"# Get-Service\n",False),(b"Get-Service\n",True),
                              (b"Write-Host 'Get-Service'\n",False),(b"<#\n.SYNOPSIS\nGet-Service\n#>",False)]:
            facts,_=powershell(data)
            r=case("PowerShell",facts)
            self.assertEqual([x["value"]["id"] for x in r["attack"]],["T1007"] if expected else [])
            self.assertEqual(r["verdict"]["rule"],"unknown")

    def test_vba_scope(self):
        def op(kind,stream,arg=""):
            return fact("source_statement",dict(module="ThisDocument",procedure="Document_Open",operation=kind,argument=arg),
                        "word/VBA/"+stream+" · строка 1")
        declaration=op("vba_procedure","A")
        for stream,arg,rule in [("A","example","macro_open_shell"),("A","","unknown"),("B","example","unknown")]:
            r=case("Word DOCM",[declaration,op("vba_shell",stream,arg)])
            self.assertEqual(r["verdict"]["rule"],rule)

    def test_broken_proof_rejected(self):
        r=case()
        r["behavior"]["identity"]["evidence_ids"]=["E-9999"]
        with self.assertRaises(ValueError):
            proof(r)


class DocumentCases(unittest.TestCase):
    def test_zip_has_no_member_reads(self):
        buf=BytesIO()
        with ZipFile(buf,"w") as z:
            z.writestr("summer.pdf.exe",b"placeholder")
            z.writestr("sub/a.txt",b"a")
        with patch.object(ZipFile,"open",side_effect=AssertionError("member read")):
            raw,facts,issues=zip_catalog(buf.getvalue(),fact)
        self.assertFalse(issues)
        self.assertEqual(raw["summary"]["files"],2)
        self.assertEqual(case("ZIP",identify=facts)["verdict"]["rule"],"zip_mask")
        self.assertEqual(case("ZIP",identify=facts,trusted=True)["verdict"]["label"],"Inconclusive")

    def test_corrupt_and_truncated_catalog(self):
        self.assertTrue(zip_catalog(b"PK\x03\x04",fact)[2])
        buf=BytesIO()
        with ZipFile(buf,"w") as z:
            for i in range(120):
                z.writestr(f"{i}.txt",b"")
            z.writestr("final.docx.lnk",b"")
        raw,facts,issues=zip_catalog(buf.getvalue(),fact)
        self.assertTrue(issues)
        self.assertEqual(len(raw["members"]),96)
        self.assertIn("zip_mask",{f["kind"] for f in facts})

    @unittest.skipUnless(shutil.which("pdfinfo") and shutil.which("pdftotext"),"poppler-utils")
    def test_pdf_text_and_annotation_are_different(self):
        with tempfile.TemporaryDirectory() as tmp:
            pdf=Path(tmp)/"pages.pdf"
            c=Canvas(str(pdf),pageCompression=1)
            c.drawString(32,500,"https://visible.example.test/")
            c.linkURL("https://target.example.test/",(30,480,280,519))
            c.save()
            s=run("structure",pdf.resolve())
        self.assertIn(s["status"],("ok","partial"),s["message"])
        r=case("PDF",s["facts"])
        self.assertEqual([x["value"] for x in r["indicators"]],["https://target.example.test/"])
        self.assertIn("visible.example.test",str(r["behavior"]["purpose"]))
        self.assertEqual(r["verdict"]["label"],"Inconclusive")


class RulesAndAI(unittest.TestCase):
    def test_rules_labels_and_unsupported_profile(self):
        spec,registry=inventory()
        self.assertEqual(spec["levels"],{"control":1,"review":14,"context":11})
        self.assertEqual(len(registry),26)
        self.assertRaises(ValueError,parse,"fake /file\n",Path("/file"),set(registry))
        self.assertRaises(ValueError,parse,"ATW_training_marker /file\n",Path("/file"),set(registry))

    @unittest.skipUnless(shutil.which("yara") or Path("/opt/atw-tools/bin/yara").is_file(),"yara CLI")
    def test_real_rule_matrix(self):
        self.assertEqual(run_cases(),dict(positive=26,negative=54,other_profile=25))

    def test_yara_cannot_declare_malware(self):
        def runner(args,cap):
            return dict(exit=0,truncated=False,stderr="",stdout="ATW_PE_service_dispatch /file\n0x1:$a: text\n")
        result=scan(Path("/file"),"PE",None,runner,base,fact)
        r=case(yara=result)
        self.assertEqual(r["yara"]["status"],"ok")
        self.assertIn("@0x1",r["yara"]["hits"][0]["where"])
        self.assertEqual(r["verdict"]["rule"],"unknown")
        self.assertFalse(roles(r))

    def test_yara_incomplete_is_no_success(self):
        def runner(args,cap):
            return dict(exit=0,truncated=True,stderr="",stdout="")
        result=scan(Path("/file"),"ELF",None,runner,base,fact)
        self.assertEqual(result["status"],"error")

    def test_ai_filters(self):
        row=dict(id="E-0042",kind="artifact:domain",value="paper.example.test",where="test")
        def claim(note):
            return ai.Claim(evidence_id=row["id"],quote=row["value"],analyst_note=note)
        one=claim("В записи есть домен paper.example.test")
        ok,rejected=ai.validate_claims([one,one,claim("Это экспорт"),claim("Найден другой адрес 192.0.2.2")],[row])
        self.assertEqual((len(ok),len(rejected)),(1,3))

    def test_no_ai_on_raw_pdf_fragments(self):
        r=case("PDF",strings=base("ok",facts=[fact("artifact:domain","paper.example.test","bytes")]))
        self.assertEqual(r["indicators"][0]["level"],"observed_string")
        self.assertNotIn("artifact:domain",[e["kind"] for e in ai.select(r["evidence"])])


class StorageChecks(unittest.TestCase):
    def test_symlink_storage_refused(self):
        with tempfile.TemporaryDirectory() as root:
            (Path(root)/"objects").symlink_to(root)
            with self.assertRaises(RuntimeError):
                Store(root)

    def test_retry_fails_on_same_size_tamper(self):
        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ,ATW_LLM_MODEL=""):
            policy=Path(root)/"catalog.json"
            policy.write_text('{"hashes":[],"indicators":[]}')
            app=create_app(root,policy)
            with TestClient(app,base_url="http://127.0.0.1") as client:
                def finish(job):
                    ref="/api/analyses/"+job["id"]
                    until=time.monotonic()+40
                    while time.monotonic()<until:
                        state=client.get(ref).json()
                        if state["status"] in ("done","failed"):
                            return ref,state
                        time.sleep(.08)
                    self.fail("timeout")
                data=b"sample-01"
                job=client.post("/api/samples",headers={**HEAD,"X-Sample-Name":"case.txt"},content=data).json()
                ref,first=finish(job)
                self.assertEqual(first["status"],"done")
                before=client.get(ref+"/report").json()
                replace=Path(root)/"tmp"
                replace.write_bytes(b"sample-02")
                replace.replace(app.state.engine.store.blobs/hashlib.sha256(data).hexdigest())
                _,state=finish(client.post(ref+"/retry",headers=HEAD).json())
                self.assertEqual(state["status"],"failed")
                self.assertIn("SHA-256",state["error"])
                self.assertEqual(client.get(ref+"/report").json(),before)
