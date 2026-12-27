#!/usr/bin/env python3
"""Prove or reject candidate defects by running tests. The result comes from the test, not from the AI.

  python3 prove.py init --target PATH --record record.json [--dispositions FILE]
  python3 prove.py run  --target PATH --record record.json --out DIR [--python PY] [--dispositions FILE]

init  scans the target and writes one record entry per open candidate, for the agent to fill in.
run   scans again (so no candidate can be left out), runs every proof and writes results.json
      and report.md.

Results:  confirmed       normal use works, harmless input is quiet, and the attack takes effect
          not_reproduced  normal use works and the attack has no effect
          needs_human     cannot be shown by a safe local test; the reason is recorded
          inconclusive    the test did not run properly; this never counts as a pass

Exit codes: 0 = every candidate has a result, 1 = something is inconclusive or missing, 2 = error.
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import scan as scanner      # noqa: E402
import tls_lab              # noqa: E402

INSPECTION = {"PY-SEC-01", "PY-DBG-01", "PY-NET-03", "PY-NET-04", "PY-NET-05", "PY-LOG-01", "PY-LCF-01", "PY-AIM-01",
              "PY-OLD-01", "PY-OLD-02", "PY-OLD-03", "PY-OLD-04", "PY-OLD-05", "PY-OLD-06", "PY-NET-06"} | scanner.checks_safety.INSPECTION | {r for r in scanner.RULES if r.startswith("EXP-")}     # settled by reading the line, not by running it
NO_PROOF = {"intentional": "The code does this on purpose; a person decides if that is acceptable",
            "inspection": "Visible in the source; no test needed to see it",
            "needs_equipment": "Needs hardware, a license or a live service that is not available",
            "unsafe_to_test": "A test could cause harm"}
TEXT_FIELDS = ("input_source", "impact")


def entry_problems(entry, finding):
    out = [f"{k} is empty" for k in TEXT_FIELDS if len(str(entry.get(k) or "").split()) < 3]
    proof, reason = entry.get("proof"), entry.get("no_proof_reason")
    if bool(proof) == bool(reason):
        out.append("give either proof or no_proof_reason, not both and not neither")
    if reason and reason not in NO_PROOF:
        out.append(f"no_proof_reason must be one of {', '.join(NO_PROOF)}")
    if reason == "inspection" and finding["rule"] not in INSPECTION:
        out.append(f"{finding['rule']} needs a test, inspection is not enough")
    return out


def child(proof, step, watch, out, work):
    tls_lab.loopback_only()
    lines = tls_lab.watch_lines(watch)
    result = {"value": None, "exception": None}
    try:
        module = tls_lab.load_adapter(proof)
        result["value"] = getattr(module, step)(os.environ["TARGET_ROOT"], work)
        if not isinstance(result["value"], bool):
            result["exception"] = f"{step} must return True or False, got {type(result['value']).__name__}"
            result["value"] = None
    except BaseException as exc:
        result["exception"] = f"{type(exc).__name__}: {exc}"[:500]
    sys.settrace(None)
    result["executed_lines"] = sorted(lines)
    with open(out, "w") as fh:
        json.dump(result, fh)
    os._exit(0)


def run_step(proof, step, root, watch, python, timeout=60):
    with tempfile.TemporaryDirectory(prefix="proof") as d:
        work, out = os.path.join(d, "work"), os.path.join(d, "out.json")
        os.mkdir(work)
        try:
            p = subprocess.run([python, os.path.abspath(__file__), "--child", os.path.abspath(proof), step,
                                os.path.join(root, watch), out, work], cwd=work, capture_output=True,
                               text=True, timeout=timeout, env=tls_lab.clean_env(root, work))
            note = p.stderr[-300:]
        except subprocess.TimeoutExpired:
            note = f"no answer within {timeout} s"
        if os.path.exists(out):
            return json.load(open(out))
    return {"value": None, "exception": f"test process gave no result: {note}", "executed_lines": []}


def reached(lines, span):
    return any(span[0] <= n <= span[1] for n in lines)


def run_proof(proof, finding, root, python=sys.executable, span=None):
    """One result for one finding on one copy of the code. span = lines that must have run."""
    root, span = os.path.abspath(root), span or (finding["line"], finding["end_line"])
    if finding["rule"].startswith("PY-TLS"):
        # An environment CA setting can hide a requests session defect, so test with and without it.
        runs = [tls_lab.run_lab(proof, root, finding["file"], python, ca) for ca in (True, False)]
        good, bad = runs[0]["cases"][0], [c for r in runs for c in r["cases"][1:]]
        lines = [n for r in runs for c in r["cases"] for n in c["client"]["executed_lines"]]
        normal = good["result"] == "pass"
        hits = sorted({f"{c['id']} {c['description']}" for c in bad if c["observed"] == "accepted"})
        errors = [f"{c['id']}: {c['client']['exception']}" for c in bad if c["result"] == "inconclusive"]
        detail = {"normal_use": normal, "attack_effect": bool(hits), "accepted_bad_certificates": hits,
                  "cases_run": 10}
        if not normal:
            errors.insert(0, f"FA-01: {good['client']['exception'] or good['observed']}")
    else:
        steps = {s: run_step(proof, s, root, finding["file"], python) for s in ("normal_use", "control", "attack")}
        lines = [n for s in steps.values() for n in s["executed_lines"]]
        normal = steps["normal_use"]["value"] is True
        errors = [f"{k}: {v['exception']}" for k, v in steps.items() if v["value"] is None]
        if steps["normal_use"]["value"] is False:
            errors.append("normal_use returned False: ordinary use does not work")
        if steps["control"]["value"] is True:
            errors.append("control returned True: the test reports an attack on harmless input")
        detail = {k: v["value"] for k, v in steps.items()}
        detail["attack_effect"] = detail.pop("attack")
    detail["flagged_code_ran"] = reached(lines, span)
    if not detail["flagged_code_ran"]:
        errors.append(f"lines {span[0]}-{span[1]} of {finding['file']} never ran, so the test proves nothing")
    if errors:
        result = "inconclusive"
    else:
        result = "confirmed" if detail["attack_effect"] else "not_reproduced"
    return {"result": result, "detail": detail, "errors": errors}


def skeleton(f):
    entry = {"fingerprint": f["fingerprint"], "rule": f["rule"], "where": f"{f['file']}:{f['line']}",
            "input_source": "", "impact": "", "proof": None, "no_proof_reason": None, "note": ""}
    if f["rule"].startswith("PY-QLT-"):        # settled by reading; nothing to attack
        entry.update(no_proof_reason="inspection", input_source="none, this is a quality finding", impact="other defects are harder to find and to test")
    return entry


def cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


def report(results, scan_result, target):
    order = ["confirmed", "needs_human", "inconclusive", "not_reproduced"]
    results = sorted(results, key=lambda r: (order.index(r["result"]), r["finding"]["file"], r["finding"]["line"]))
    count = {k: sum(r["result"] == k for r in results) for k in order}
    out = [f"# Python security defect test report: {target}", "",
           f"**{count['confirmed']} confirmed**, {count['needs_human']} need a person, "
           f"{count['inconclusive']} inconclusive, {count['not_reproduced']} not reproduced. "
           f"{scan_result['files_scanned']} files scanned, {len(scan_result['not_scanned'])} could not be scanned.", ""]
    for n in scan_result["not_scanned"]:
        out.append(f"- Not scanned: `{n['file']}` ({n['reason']})")
    out += ["", "| Result | What | Where | ID |", "|---|---|---|---|"]
    for r in results:
        f = r["finding"]
        out.append(f"| {r['result'].replace('_', ' ')} | {f['cwe']} {f['title']} | `{cell(f['file'])}:{f['line']}` | {f['fingerprint']} |")
    for r in results:
        f, e = r["finding"], r["entry"]
        out += ["", f"## {f['file']}:{f['line']} ({r['result'].replace('_', ' ')})", "",
                f"**{f['cwe']} {f['title']}**, in `{f['scope']}`", "", "```python", f["code"], "```", ""]
        if f["only_when"]:
            out.append(f"- Only when: `{' and '.join(f['only_when'])}`")
        out += [f"- Where the input comes from: {e.get('input_source')}", f"- What could happen: {e.get('impact')}"]
        if e.get("no_proof_reason"):
            out.append(f"- Not tested: {NO_PROOF.get(e['no_proof_reason'], e['no_proof_reason'])}")
        for k, v in (r.get("detail") or {}).items():
            out.append(f"- {k.replace('_', ' ').capitalize()}: {', '.join(v) if isinstance(v, list) else v}")
        out += [f"- Problem: {p}" for p in r["errors"]]
        if e.get("note"):
            out.append(f"- Note: {e['note']}")
    return "\n".join(out) + "\n"


def main():
    if len(sys.argv) == 7 and sys.argv[1] == "--child":
        child(*sys.argv[2:])
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=("init", "run"))
    ap.add_argument("--target", required=True)
    ap.add_argument("--record", required=True)
    ap.add_argument("--out", default="defect-test-results")
    ap.add_argument("--python", default=sys.executable, help="interpreter that has the target's packages")
    ap.add_argument("--dispositions")
    ap.add_argument("--facts", help="package facts from legacy.py --collect")
    a = scanner.parse(ap)
    if not os.path.isdir(a.target):
        ap.error("--target must be a folder")
    found = scanner.scan(a.target, scanner.load_dispositions(a.dispositions),
                         facts=json.load(open(a.facts, encoding="utf-8")) if a.facts else None)
    todo = {f["fingerprint"]: f for f in found["findings"] if f["status"] == "open"}
    if a.action == "init":
        if os.path.exists(a.record):
            ap.error(f"{a.record} already exists; delete it or choose another name")
        with open(a.record, "w", encoding="utf-8") as fh:
            json.dump({"findings": [skeleton(f) for f in todo.values()], "attribution": scanner.trail("code scanned", f"{len(todo)} candidates", os.path.basename(os.path.abspath(a.target)))}, fh, indent=2)
        print(f"{len(todo)} candidates written to {a.record}")
        return 0
    base = os.path.dirname(os.path.abspath(a.record))
    entries = {e["fingerprint"]: e for e in json.load(open(a.record, encoding="utf-8"))["findings"]}
    results = []
    for fp, f in todo.items():
        entry = entries.pop(fp, None)
        r = {"finding": f, "entry": entry or {}, "errors": [], "detail": {}}
        r["errors"] = ["no entry in the record"] if entry is None else entry_problems(entry, f)
        if r["errors"]:
            r["result"] = "inconclusive"
        elif entry.get("no_proof_reason"):
            r["result"] = "needs_human"
        else:
            path = os.path.join(base, entry["proof"])
            if os.path.exists(path):
                r.update(run_proof(path, f, a.target, a.python))
            else:
                r.update(result="inconclusive", errors=[f"proof file {entry['proof']} does not exist"])
        results.append(r)
        print(f"{r['result']:<15} {f['rule']} {f['file']}:{f['line']}" + "".join(f"\n                {p}" for p in r["errors"]))
    for fp in entries:
        print(f"record entry {fp} matches nothing in the code any more")
    scanner.exposure.keep_private(a.out) if scanner.exposure else os.makedirs(a.out, exist_ok=True)
    count = {k: sum(r["result"] == k for r in results) for k in ("confirmed", "needs_human", "inconclusive", "not_reproduced")}
    who = scanner.trail("findings tested", ", ".join(f"{n} {k.replace('_', ' ')}" for k, n in count.items() if n) or "none", os.path.basename(os.path.abspath(a.target)), json.load(open(a.record, encoding="utf-8")).get("attribution") or (), os.path.basename(a.record))
    with open(os.path.join(a.out, "results.json"), "w", encoding="utf-8") as fh:
        json.dump({"tool": "python-security-defect-testing", "version": scanner.VERSION,
                   "not_scanned": found["not_scanned"], "results": results, "attribution": who}, fh, indent=2)
    with open(os.path.join(a.out, "report.md"), "w", encoding="utf-8") as fh:
        fh.write(report(results, found, os.path.basename(os.path.abspath(a.target))) + scanner.trail_text(who))
    return 1 if any(r["result"] == "inconclusive" for r in results) or found["not_scanned"] else 0


if __name__ == "__main__":
    sys.exit(main())
