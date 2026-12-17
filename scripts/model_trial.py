"""Replay frozen static evidence locally and measure hypotheses after blind review."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import secrets
import statistics
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from artifact_triage import ai

DEFAULT_SUITE = ROOT / "tests/data/model-suite.json"
OK = {"ok", "partial"}
JUDGMENTS = {"supported", "unsupported", "contradicted"}


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_new(path, obj):
    # Never overwrite raw runs or a review that somebody has already labeled.
    with Path(path).open("x", encoding="utf-8") as handle:
        json.dump(obj, handle, ensure_ascii=False, indent=2)
        handle.write("\n")


def check_suite(suite):
    cases = suite["cases"]
    if not cases or len({c["sample"] for c in cases}) != len(cases):
        raise ValueError("Empty suite or duplicate samples.")
    for c in cases:
        if not c["targets"] or not c["evidence"] or c["packet_sha256"] != ai.digest(c["evidence"]):
            raise ValueError("Invalid packet " + c["sample"])


def execute(suite, model, base, timeout, profile):
    check_suite(suite)
    rows = []
    for case in suite["cases"]:
        tic = time.monotonic()
        out = ai.analyze_packet(case["evidence"], base, model, timeout)
        rows.append({k:out[k] for k in ("status", "message", "claims", "rejected")} | {
            "sample":case["sample"], "wall_ms":round((time.monotonic()-tic)*1000),
            "packet_sha256":case["packet_sha256"], "served_model":out["raw"].get("served_model"),
            "usage":out["raw"].get("usage")})
    return {"suite_sha256":ai.digest(suite), "contract_sha256":ai.contract_digest(),
            "model":model, "profile":profile, "rows":rows}


def check_runs(suite, runs):
    check_suite(suite)
    rows = [(c["sample"], c["packet_sha256"]) for c in suite["cases"]]
    for run in runs:
        if (run["suite_sha256"] != ai.digest(suite) or
            [(r["sample"], r["packet_sha256"]) for r in run["rows"]] != rows):
            raise ValueError("Packet set, order or hashes differ.")
        if len({r["served_model"] for r in run["rows"] if r["served_model"]}) > 1:
            raise ValueError("A run mixed responding model identities.")
    if runs[0]["contract_sha256"] != runs[1]["contract_sha256"] or runs[0]["profile"] != runs[1]["profile"]:
        raise ValueError("Prompt, schema, generation settings or comparison profile differ.")
    actual = [{r["served_model"] for r in run["rows"] if r["served_model"]} for run in runs]
    if runs[0]["model"] == runs[1]["model"] or actual[0] & actual[1]:
        raise ValueError("Compare two distinct models.")


def make_review(suite, runs, order):
    review = []
    for case, name, pair in zip(suite["cases"], order.keys(), order.values(), strict=True):
        if name != case["sample"] or sorted(pair) != [0, 1]:
            raise ValueError("Invalid blinding key.")
        outputs = []
        for index in pair:
            row = runs[index]["rows"][len(review)]
            outputs.append({"status":row["status"], "claims":[
                {"note":claim["analyst_note"], "support":claim["support"], "judgment":None}
                for claim in row["claims"]], "covered":[None for _ in case["targets"]]})
        review.append({"sample":name, "targets":case["targets"], "evidence":case["evidence"], "outputs":outputs})
    return {"cases":review}


def score(suite, runs, key, labeled):
    check_runs(suite, runs)
    if key["run_hashes"] != [ai.digest(run) for run in runs]:
        raise ValueError("Key belongs to different runs.")
    expected = make_review(suite, runs, key["order"])
    counters = [Counter(), Counter()]
    for case, reference in zip(labeled["cases"], expected["cases"], strict=True):
        order = key["order"][reference["sample"]]
        for index, out, original in zip(order, case["outputs"], reference["outputs"], strict=True):
            counts = counters[index]
            for claim, ref in zip(out["claims"], original["claims"], strict=True):
                if claim["judgment"] not in JUDGMENTS:
                    raise ValueError("Each accepted hypothesis requires a judgment.")
                ref["judgment"] = claim["judgment"]
                counts[claim["judgment"]] += 1
            for j,(v,_) in enumerate(zip(out["covered"], original["covered"], strict=True)):
                # Errors, abstentions and rejected-only outputs cannot cover an expected fact.
                if type(v) is not bool or (v and (not original["claims"] or original["status"] not in OK)):
                    raise ValueError("Fact coverage needs a Boolean judgment and an accepted hypothesis.")
                original["covered"][j] = v
                counts["target_total"] += 1
                counts["target_covered"] += int(v)
    if labeled != expected:
        raise ValueError("Only judgment and covered may be changed.")
    stats = []
    for run, count in zip(runs, counters):
        rows = run["rows"]
        successful = [r for r in rows if r["status"] in OK]
        accepted = sum(len(r["claims"]) for r in rows)
        rejected = sum(len(r["rejected"]) for r in rows)
        stats.append({"model":run["model"], "profile":run["profile"], "cases":len(rows),
            "valid_responses":len(successful), "errors":len(rows)-len(successful),
            "abstentions":sum(not r["claims"] and not r["rejected"] for r in successful),
            "rejected_only":sum(not r["claims"] and bool(r["rejected"]) for r in successful),
            "accepted_claims":accepted, "rejected_claims":rejected,
            "supported":count["supported"], "unsupported":count["unsupported"], "contradicted":count["contradicted"],
            "supported_fraction_of_accepted":count["supported"]/accepted if accepted else None,
            "target_hits":count["target_covered"], "target_total":count["target_total"],
            "coverage_all_scheduled":count["target_covered"]/count["target_total"] if count["target_total"] else None,
            "median_success_ms":statistics.median(r["wall_ms"] for r in successful) if successful else None})
    return stats


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", type=Path, default=DEFAULT_SUITE)
    cmd = parser.add_subparsers(dest="command", required=True)
    one = cmd.add_parser("run")
    one.add_argument("--model", required=True)
    one.add_argument("--base", default=os.getenv("ATW_LLM_BASE", ai.DEFAULT_BASE))
    one.add_argument("--timeout", type=int, default=120)
    one.add_argument("--profile", required=True, help="Identical context, quantization class, hardware and runtime settings")
    one.add_argument("--out", required=True, type=Path)
    for command in ("blind", "score"):
        sub = cmd.add_parser(command)
        sub.add_argument("a", type=Path)
        sub.add_argument("b", type=Path)
        sub.add_argument("--review", required=True, type=Path)
        sub.add_argument("--key", required=True, type=Path)
    args = parser.parse_args()
    suite = read(args.suite)
    if args.command == "run":
        if args.timeout <= 0 or not args.model.strip() or not args.profile.strip():
            parser.error("Supply a model, positive timeout and profile.")
        result = execute(suite, args.model, args.base, args.timeout, args.profile)
        write_new(args.out, result)
        failed = [r for r in result["rows"] if r["status"] not in OK]
        print(f"{args.out} · {len(result['rows'])} packets · errors {len(failed)}")
        if failed:
            print(failed[0]["message"], file=sys.stderr)
            return 2
    else:
        runs = [read(args.a), read(args.b)]
        check_runs(suite, runs)
        if args.command == "blind":
            if args.review.resolve() == args.key.resolve() or args.review.exists() or args.key.exists():
                parser.error("Supply distinct unused paths for review and key.")
            order = {c["sample"]:secrets.SystemRandom().sample([0,1], 2) for c in suite["cases"]}
            key = {"run_hashes":[ai.digest(run) for run in runs], "order":order}
            write_new(args.key, key)
            write_new(args.review, make_review(suite, runs, order))
            print("Share with the reviewer only", args.review)
        else:
            print(json.dumps(score(suite, runs, read(args.key), read(args.review)), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, KeyError, TypeError) as exc:
        sys.exit(str(exc))
