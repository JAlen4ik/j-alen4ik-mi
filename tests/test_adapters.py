"""Contract tests of adapter normalization. These do not run third-party binaries."""
import importlib.util
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from artifact_triage.sandbox import run

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("adapter_contract",ROOT/"artifact_triage/worker/static_tools.py")
worker=importlib.util.module_from_spec(spec);spec.loader.exec_module(worker)


def cli(text):
    return {"stdout":text,"exit":0,"truncated":False,"stderr":"","argv":[]}


class Adapters(unittest.TestCase):
    def test_constant_path_rejects_branch_or_overwrite(self):
        mov = "140001006: mov    $0x2a,%eax"
        ret = "14000100b: ret"
        self.assertEqual(worker.eax_before_ret([mov,ret])["value"],42)
        for stream in ([mov,"140001009: inc %eax",ret], ["100: jmp 300",mov,ret], [mov], ["101: mov %edx,%eax",ret]):
            self.assertIsNone(worker.eax_before_ret(stream))

    def test_capa_rule_metadata_and_raw_location(self):
        source={"rules":{"query system metadata":{"meta":{"attack":[{"id":"T1082","technique":"System Information Discovery"}]},"matches":[[{"type":"absolute","value":4198400},{}]]}}}
        encoded=json.dumps(source)
        with patch.object(worker.shutil,"which",return_value="/opt/bin/capa"),patch.object(worker,"cmd",return_value=cli(encoded)):
            res=worker.external("capa")
        self.assertEqual(res["raw"]["cli"]["stdout"],encoded)
        attack=next(f for f in res["facts"] if f["kind"]=="attack")
        self.assertEqual(attack["value"]["id"],"T1082")
        self.assertEqual(attack["value"]["location"]["value"],4198400)

    def test_floss_pins_static_only(self):
        calls=[]
        def invoke(args,cap):
            calls.append(args)
            return cli("  --string-type {static,stack,decoded}") if "--help" in args else cli('{"strings":{"static_strings":[{"string":"training","offset":3}]}}')
        with patch.object(worker.shutil,"which",return_value="/opt/bin/floss"),patch.object(worker,"cmd",side_effect=invoke):
            res=worker.external("floss")
        self.assertEqual(calls[-1][2:5],["--string-type","static","--"])
        self.assertEqual(res["facts"][0]["value"],"training")

    def test_yara_is_observation(self):
        with patch.object(worker.shutil,"which",return_value="/usr/bin/yara"),patch.object(worker,"cmd",return_value=cli("ATW_training_marker /input/sample\n0x0:$marker: ATW_SYNTHETIC_RECORD_V1\n")):
            res=worker.external("yara")
        self.assertEqual([f["kind"] for f in res["facts"]],["yara_match"])

    def test_bad_tool_json_is_visible(self):
        with patch.object(worker.shutil,"which",return_value="/opt/bin/capa"),patch.object(worker,"cmd",return_value=cli("partial text")):
            res=worker.external("capa")
        self.assertEqual(res["status"],"error")
        self.assertEqual(res["raw"]["cli"]["stdout"],"partial text")

    def test_malformed_certificate_directory(self):
        b=bytearray((ROOT/"fixtures/samples/ledger-pe.bin").read_bytes())
        pe=struct.unpack_from("<I",b,60)[0]
        struct.pack_into("<II",b,pe+24+112+4*8,len(b)+4096,32)
        with tempfile.NamedTemporaryFile() as f:
            f.write(b);f.flush()
            r=run("structure",Path(f.name))
        self.assertTrue(any(x["kind"]=="signature" and x["value"]=="invalid_directory" for x in r["facts"]))

    def test_invalid_ipv4_and_high_entropy_are_not_verdicts(self):
        rows=worker.strings(b"not an address: 999.2.3.4\n")["facts"]
        self.assertFalse(any(f["kind"]=="artifact:ip" for f in rows))
