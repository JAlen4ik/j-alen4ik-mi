"""Grounding, comparable trials, and source-based acceptance."""
import copy
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
import unittest

from artifact_triage import ai
from artifact_triage.worker.routing import route
from scripts import model_trial as trial
from scripts.verify_local import ghidra_matches_source


class RoutingAndEvidence(unittest.TestCase):
    def test_route_by_format_before_tool_inventory(self):
        self.assertEqual(route("yara","ZIP",{"yara":False})[0],"skipped")
        self.assertEqual(route("ghidra","ELF",{"ghidra":False})[0],"unavailable")
        self.assertIsNone(route("ghidra","ELF",{"ghidra":True}))
        self.assertIsNone(route("yara","Text",{}))
        self.assertEqual(route("structure","Malformed ELF",{})[0],"skipped")

    def test_quote_in_unsent_tail_or_another_item_is_rejected(self):
        ev = [{"id":"E-1","kind":"artifact:url","value":"a"*1460+"secret_tail","where":"bytes"},
              {"id":"E-2","kind":"artifact:url","value":"wrong_item", "where":"bytes"}]
        def proposed(q):
            return {"evidence_id":"E-1","quote":q,"analyst_note":"гипотеза"}
        acc,rej = ai.validate(json.dumps({"claims":[proposed(q) for q in ("secret_tail","wrong_item","aaa")]}),ai.select(ev))
        self.assertEqual((len(acc),len(rej)),(1,2))

    def test_grounding_derives_type_and_does_not_move_a_quote(self):
        packet = [{"id":"E-52","kind":"artifact:url","value":"https://telemetry.example.test/health"},
                  {"id":"E-55","kind":"assembly_function","value":'{"name": "main", "calls": ["write_notice"]}'},
                  {"id":"E-57","kind":"assembly_function","value":'{"name": "write_notice", "calls": ["puts@plt"]}'}]
        def proposed(eid,quote,note):
            return {"evidence_id":eid,"quote":quote,"analyst_note":note}
        candidates = [
            proposed("E-52",packet[0]["value"],"URL найден в файле."),
            proposed("E-55",'"calls": ["write_notice"]',"main вызывает write_notice."),
            proposed("E-57",'"calls": ["write_notice"]',"Вызов привязан к другой функции."),
            proposed("E-57","puts@plt","write_notice вызывает puts."),
        ]
        accepted, rejected = ai.validate(json.dumps({"claims":candidates}),packet)
        self.assertEqual([c["interpretation"] for c in accepted],
                         ["embedded_artifact","code_reference","code_reference"])
        self.assertEqual([c["evidence_ids"] for c in rejected],[["E-57"]])
        self.assertEqual(rejected[0]["reason"],"The quote is absent from the cited record.")

    def test_ledger_exports_and_return_use_exact_citations(self):
        suite = trial.read(trial.DEFAULT_SUITE)
        evidence = next(case["evidence"] for case in suite["cases"] if case["sample"] == "ledger-pe.bin")
        packet = ai.citation_packet(evidence)
        refs = {ref:(row["id"],quote) for row in packet for ref,quote in row["citations"].items()}
        exports = [item for item in packet if item["kind"] == "export"]
        self.assertEqual([list(item["citations"].values()) for item in exports], [["ledger_entry"],["ledger_value"]])
        return_ref, = [ref for ref, (_, quote) in refs.items() if quote.startswith('"eax_before_return"')]
        return_quote = refs[return_ref][1]
        self.assertIn('"value": 42, "mov_address":', return_quote)
        self.assertIn('"ret_address":', return_quote)
        picked = [return_ref, *(next(iter(item["citations"])) for item in exports)]
        choices = {"claims":[{"citation_id":ref,"analyst_note":"Проверить фрагмент."} for ref in picked]}
        accepted, rejected = ai.validate_choices(json.dumps(choices), refs, evidence)
        self.assertFalse(rejected)
        self.assertEqual([row["support"][0] for row in accepted],
                         [{"evidence_id":refs[ref][0],"quote":refs[ref][1]} for ref in picked])
        # Reject all three malformed quotes produced on the real laptop under 0.2.1.
        bad_quotes = ['"eax_before_return": {"register": "EAX", "value": 42}',
                      '"value": "ledger_entry"', '"value": "ledger_value"']
        legacy = [{"evidence_id":refs[ref][0],"quote":bad,"analyst_note":"Проверить фрагмент."}
                  for ref,bad in zip(picked,bad_quotes)]
        valid, invalid = ai.validate(json.dumps({"claims":legacy}), evidence)
        self.assertFalse(valid)
        self.assertEqual(len(invalid), 3)

    def test_choices_reject_unoffered_id_or_misbound_quote(self):
        evidence = [{"id":"E-1","kind":"export","value":"ledger_entry"},
                    {"id":"E-2","kind":"export","value":"ledger_value"}]
        refs = {"E-1.1":("E-1","ledger_entry"), "E-2.1":("E-2","ledger_entry")}
        choices = {"claims":[{"citation_id":key,"analyst_note":"Проверить экспорт."}
                             for key in ("E-1.1","E-2.1","E-99.1")]}
        accepted, rejected = ai.validate_choices(json.dumps(choices), refs, evidence)
        self.assertEqual([row["evidence_ids"] for row in accepted], [["E-1"]])
        self.assertEqual(len(rejected), 2)
        self.assertEqual(rejected[0]["reason"], "The quote is absent from the cited record.")
        self.assertIn("E-99.1",rejected[1]["reason"])
        self.assertEqual(rejected[1]["support"],[])

    def test_truncated_code_citations_use_only_sent_text(self):
        function = {"name":"handler", "pseudocode":"read_bytes(); " * 160 + "UNSENT_TAIL"}
        supplied = ai.select([{"id":"E-8","kind":"decompiled_function","value":function,"where":"entry"}])
        row, = ai.citation_packet(supplied)
        self.assertTrue(any("read_bytes" in quote for quote in row["citations"].values()))
        for quote in row["citations"].values():
            self.assertIn(quote,supplied[0]["value"])
            self.assertLessEqual(len(quote),ai.MAX_QUOTE)
            self.assertNotIn("UNSENT_TAIL",quote)

    def test_decompiler_check_validates_source(self):
        def row(name,code,calls=(),address=""):
            return {"kind":"decompiled_function","value":{"name":name,"pseudocode":code,"calls":calls,"address":address}}
        good = [row("main","int main(){write_notice();return 0;}",["write_notice"]),
                row("write_notice","void write_notice(){puts(s);}",["puts"])]
        self.assertTrue(ghidra_matches_source("notice-elf.bin",good))
        self.assertFalse(ghidra_matches_source("notice-elf.bin",good[:1]))
        self.assertFalse(ghidra_matches_source("ledger-pe.bin",[row("ledger_value","return 7;")]))
        self.assertTrue(ghidra_matches_source("ledger-pe.bin",[row("FUN_01","return 0x2a; ",address="140001006")]))

    def test_priority_includes_direct_callee(self):
        rows = [{"id":str(i),"kind":"assembly_function","value":{"name":n,"calls":c},"where":"text"}
                for i,(n,c) in enumerate([("init",[]),("setup",[]),("main",["handle"]),("handle",[])])]
        packet=ai.select(rows)
        self.assertEqual([json.loads(e["value"])["name"] for e in packet][:2],["main","handle"])


class Trial(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.packet=[{"id":"E-01","kind":"format","where":"headers","value":"PE"}]
        cls.suite={"cases":[{"sample":"test.bin","file_sha256":"fixture","targets":["PE"],
                             "evidence":cls.packet,"packet_sha256":ai.digest(cls.packet)}]}
        class Fixture(BaseHTTPRequestHandler):
            def log_message(self,*args): pass
            def do_POST(self):
                body=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                assert "targets" not in body["messages"][1]["content"]
                claim={"citation_id":"E-01.1","analyst_note":"Формат PE."}
                items=[claim] if body["model"]=="contract-a" else []
                reply={"model":body["model"],"choices":[{"message":{"content":json.dumps({"claims":items})}}]}
                data=json.dumps(reply).encode()
                self.send_response(200); self.send_header("Content-Length",str(len(data))); self.end_headers(); self.wfile.write(data)
        with HTTPServer(("127.0.0.1",0),Fixture) as server:
            thread=threading.Thread(target=server.serve_forever); thread.start()
            try:
                base=f"http://127.0.0.1:{server.server_port}/v1"
                cls.runs=[trial.execute(cls.suite,name,base,2,"contract-fixture") for name in ("contract-a","contract-b")]
            finally: server.shutdown(); thread.join()
        cls.key={"run_hashes":[ai.digest(r) for r in cls.runs],"order":{"test.bin":[1,0]}}
        cls.blank=trial.make_review(cls.suite,cls.runs,cls.key["order"])

    def labeled(self):
        v=copy.deepcopy(self.blank); abstain,good=v["cases"][0]["outputs"]
        good["claims"][0]["judgment"]="supported";good["covered"]=[True];abstain["covered"]=[False]
        return v

    def test_http_fixture_blind_scoring_and_abstention(self):
        self.assertNotIn("contract-a",json.dumps(self.blank))
        a,b=trial.score(self.suite,self.runs,self.key,self.labeled())
        self.assertEqual((a["supported"],a["target_hits"],b["abstentions"]),(1,1,1))
        self.assertIsNone(b["supported_fraction_of_accepted"])

    def test_requires_full_labels_and_no_edit_to_note(self):
        with self.assertRaises(ValueError): trial.score(self.suite,self.runs,self.key,self.blank)
        altered=self.labeled();altered["cases"][0]["outputs"][1]["claims"][0]["note"]="different"
        with self.assertRaises(ValueError): trial.score(self.suite,self.runs,self.key,altered)

    def test_refuses_mixed_trials_and_anonymous_alias_collision(self):
        for field in ("contract_sha256","profile","suite_sha256"):
            bad=copy.deepcopy(self.runs);bad[1][field]+="x"
            with self.assertRaises(ValueError):trial.check_runs(self.suite,bad)
        bad=copy.deepcopy(self.runs);bad[1]["rows"][0]["served_model"]="contract-a"
        with self.assertRaises(ValueError):trial.check_runs(self.suite,bad)
