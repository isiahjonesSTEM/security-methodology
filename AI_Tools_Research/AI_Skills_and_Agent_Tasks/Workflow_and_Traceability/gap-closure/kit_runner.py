"""What every test kit shares: steps, results and a report. A kit imports this, marks its steps with @step and calls main().

A step returns True or False, or raises Skip with the reason. A manual step returns Manual with what a person does and
checks; the person records the answer with --answer STEP=pass or STEP=fail. A skipped or unanswered step is never a pass."""
import argparse
import datetime as dt
import json
import os
import platform
import sys
import traceback

STEPS = []


class Skip(Exception):
    pass


class Manual(Exception):
    pass


def step(name, title, closes=""):
    def keep(f):
        STEPS.append((name, title, closes, f))
        return f
    return keep


def main(skill, doc, options=()):
    ap = argparse.ArgumentParser(description=doc, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("only", nargs="*", help="steps to run; all when empty")
    ap.add_argument("--list", action="store_true", help="show the steps and run nothing")
    ap.add_argument("--out", default="kit-results")
    ap.add_argument("--answer", action="append", default=[], metavar="STEP=pass|fail", help="what a person saw in a manual step")
    ap.add_argument("--by", default="", help="the person who gives the answers")
    for flag, text in options:
        ap.add_argument(flag, help=text)
    a = ap.parse_args()
    unknown = set(a.only) - {s[0] for s in STEPS}
    if unknown:
        ap.error(f"unknown step {', '.join(sorted(unknown))}")
    if a.list:
        for name, title, closes, _ in STEPS:
            print(f"{name:<14} {title}{' (' + closes + ')' if closes else ''}")
        return 0
    answers = dict(x.split("=", 1) for x in a.answer if "=" in x)
    if answers and not a.by:
        ap.error("--answer needs --by with the name of the person who looked")
    rows = []
    for name, title, closes, f in STEPS:
        if a.only and name not in a.only:
            continue
        detail = ""
        try:
            got = f(a)
            ok, detail = got if isinstance(got, tuple) else (got, "")
            result = "pass" if ok else "fail"
        except Skip as x:
            result, detail = "skipped", str(x)
        except Manual as x:
            result, detail = "waiting", str(x)
            if answers.get(name) in ("pass", "fail"):
                result, detail = answers[name], f"seen by {a.by}. {x}"
        except Exception:       # a broken step is a result too
            result, detail = "fail", traceback.format_exc()[-900:]
        rows.append({"step": name, "title": title, "closes": closes, "result": result, "detail": str(detail)[-1200:]})
        print(f"{result:<8} {name}: {title}")
        if result != "pass" and detail:
            print("         " + str(detail).strip()[-900:].replace("\n", "\n         "))
    os.makedirs(a.out, exist_ok=True)
    info = {"skill": skill, "date": dt.date.today().isoformat(), "system": platform.system(), "release": platform.release(), "machine": platform.machine(), "python": platform.python_version(), "steps": rows}
    with open(os.path.join(a.out, "kit-results.json"), "w", encoding="utf-8") as fh:
        json.dump(info, fh, indent=1)
    with open(os.path.join(a.out, "kit-results.md"), "w", encoding="utf-8") as fh:
        fh.write(f"# Test kit results: {skill}\n\n{info['system']} {info['release']} on {info['machine']}, Python {info['python']}, {info['date']}\n\n| Step | What | Result | Detail |\n|---|---|---|---|\n")
        fh.writelines(f"| {r['step']} | {r['title']} | {r['result']} | {r['detail'][:300].replace('|', '/').replace(chr(10), ' ')} |\n" for r in rows)
    print(f"Results are in {os.path.join(a.out, 'kit-results.json')}. They name this computer's system, not its owner.")
    return int(any(r["result"] == "fail" for r in rows))


def model_score(a, samples):
    """Compare a model's answers with the labeled samples. Without answers, write the questions."""
    with open(samples, encoding="utf-8") as fh:
        rows = [json.loads(x) for x in fh if x.strip()]
    if not a.answers:
        os.makedirs(a.out, exist_ok=True)
        with open(os.path.join(a.out, "model-questions.jsonl"), "w", encoding="utf-8") as fh:
            fh.writelines(json.dumps({"id": r["id"], "code": r["code"]}) + "\n" for r in rows)
        raise Skip(f"wrote {len(rows)} questions to {os.path.join(a.out, 'model-questions.jsonl')}. Give them to your model with the skill's single file, save one line per answer such as "
                   '{"id": "...", "defect": true}, and run this step again with --answers FILE')
    with open(a.answers, encoding="utf-8") as fh:
        said = {x["id"]: bool(x["defect"]) for x in (json.loads(y) for y in fh if y.strip())}
    lost = [r["id"] for r in rows if r["id"] not in said]
    if lost:
        return False, f"{len(lost)} questions have no answer, such as {lost[0]}"
    hit = sum(r["defect"] and said[r["id"]] for r in rows)
    wrong = sum(not r["defect"] and said[r["id"]] for r in rows)
    found, right = hit / max(1, sum(r["defect"] for r in rows)), hit / max(1, hit + wrong)
    return found >= 0.8 and right >= 0.8, f"found {found:.0%} of the defects, and {right:.0%} of its reports were right. The step passes at 80% for both"
