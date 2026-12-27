#!/usr/bin/env python3
"""Who, what, when, where, how and why: the same six answers for every action and decision, by a person or an AI, in every skill.

Shared by all skills. It adds --by, --agent, --model, --session, --why and --where to each command, keeps the answers in the history
of the record, and puts them into every report, handoff and export.

  python3 attribution.py show FILE [FILE ...]      the trail in reports, evidence and handoffs, in one table
  python3 attribution.py missing FILE [FILE ...]   only what is missing. Exit code 1 if something is

An agent can set ACTOR_BY, ACTOR_MODEL, ACTOR_SESSION and ACTOR_WHY once for its session. Commands that do not name anybody use them.

An AI that does not name itself, its model, its session and its reason is refused. What a person left out is shown as NOT GIVEN.
Python 3.9 or later, standard library only.
"""
import argparse
import csv
import datetime as dt
import functools
import json
import os
import re
import sys

HEAD = "Traceability: who, what, when, where, how and why"
COLUMNS = ("when", "who", "human_or_ai", "model", "session", "what", "about", "where", "how", "why", "evidence", "decision")
DECISION = re.compile(r"approv|decid|decision|releas|reject|accept|sign|roles given|limits set|polic|review|confirm|challeng|clos|reopen|defer|delegat|handed|kept with|skip|debt opened|allow|chosen|planned|taken out|final|way of working", re.I)
PLAIN = re.compile(r"\b(recorded|collected)\b", re.I)      # written down, and decided by somebody else
WHY = ("why", "reason", "concession", "weak_because", "change")
RUN = {}        # what the current command said about itself
OPTIONS = (("--by", {"help": "name of the person or AI doing this"}), ("--agent", {"action": "store_true", "help": "the one doing this is an AI or a script"}), ("--model", {"help": "the AI model, with its version"}),
           ("--session", {"help": "an ID for this AI session"}), ("--why", {"help": "why this is done now"}), ("--where", {"help": "where it is done: plant, environment, repository or device"}))
text = lambda x: x.strip() if isinstance(x, str) else ""


def parse(ap, argv=None):
    """parse_args for every tool: each command can say who, where and why, and an AI has to."""
    subs = [p for x in ap._actions if isinstance(x, argparse._SubParsersAction) for p in dict.fromkeys(x.choices.values())]
    for p in subs or [ap]:
        have = {x.dest for x in p._actions}
        for name, how in OPTIONS:
            if name[2:] not in have:
                p.add_argument(name, **how)
    a = ap.parse_args(argv)
    do = next((getattr(a, k) for k in ("do", "action", "command") if text(getattr(a, k, None))), "")
    own = subs and next((x for s in ap._actions if isinstance(s, argparse._SubParsersAction) for n, x in s.choices.items() if n == do), None) or ap
    named = any("--model" in x.option_strings for x in own._actions)       # not a model that somebody asks about
    model, session, by = text(a.model) if named else "", text(a.session), text(a.by)
    ai, env = bool(a.agent or model or session), {k: os.environ.get(f"ACTOR_{k.upper()}", "").strip() for k in ("by", "model", "session", "why")}
    if not by and env["by"]:
        by, ai = env["by"], ai or bool(env["model"] or env["session"])
    why = next((text(getattr(a, k, None)) for k in WHY if text(getattr(a, k, None))), "")
    if ai and by.casefold() == env["by"].casefold():
        model, session, why = model or env["model"], session or env["session"], why or env["why"]
    files = [os.path.basename(f) for k in ("evidence", "report", "file") for f in (lambda y: y if isinstance(y, list) else [y])(getattr(a, k, None)) if text(f)]
    tool = os.path.basename(sys.argv[0]) or "a script"
    role = text(getattr(a, "role", None))
    RUN.clear()
    RUN.update(by=by, kind="agent" if ai else "person" if by else "", model=model, session=session, why=why, where=next((text(getattr(a, k, None)) for k in ("where", "place", "env", "fix_in") if text(getattr(a, k, None))), ""),
               how=f"{tool} {do}".strip() + (f" as {role}" if role else "") + (f", done on {a.on}" if text(getattr(a, "on", None)) else ""), evidence="; ".join(files))
    lack = [n for n, x in (("--by", RUN["by"]), ("--model", model), ("--session", session), ("--why", why)) if not x] if ai else []
    if lack:
        print(f"REFUSED: an AI has to say who it is and why it does this. Missing: {', '.join(lack)}. Every step is traceable, or it does not count")
        sys.exit(1)
    return a


def environment():
    """For a tool that starts another one: the same answers go on."""
    return {f"ACTOR_{k.upper()}": RUN.get(k) or "" for k in ("by", "model", "session", "why")}


def note(who, kind):
    """The answers of the current command, for one entry of a history. JSON, or None when a library is used without a command."""
    if not RUN:
        return None
    x = {k: y for k, y in RUN.items() if y and k not in ("by", "kind")}
    if kind == "tool" and RUN["by"]:
        x.update(by=RUN["by"], kind=RUN["kind"])
    elif kind != "tool" and RUN["by"] and " ".join(RUN["by"].split()).casefold() != " ".join((who or "").split()).casefold():
        x = {k: y for k, y in x.items() if k == "how"}      # somebody else's step, read from a form or another system
    return json.dumps(x, sort_keys=True)


def entry(when, who, kind, what, about="", run=None, where="", why="", evidence="", how=""):
    r = json.loads(run) if isinstance(run, str) and run else run or {}
    if kind == "tool":
        who, kind = r.get("by") or "", r.get("kind") or ""
    ai = kind == "agent"
    return {"when": when or "", "who": who or "NOT NAMED", "human_or_ai": "AI" if ai else "human" if kind == "person" else "not known", "model": r.get("model") or ("NOT GIVEN" if ai else ""), "session": r.get("session") or ("NOT GIVEN" if ai else ""),
            "what": what, "about": about or "", "where": r.get("where") or where or "", "how": r.get("how") or how or "", "why": r.get("why") or why or "NOT GIVEN", "evidence": r.get("evidence") or evidence or "", "decision": bool(DECISION.search(what or "") and not PLAIN.search(what or ""))}


def stamp(what, about="", where="", why="", earlier=(), evidence=""):
    """A trail for tools without a record: what came before, and this step."""
    return list(earlier or []) + [entry(dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), RUN.get("by"), RUN.get("kind"), what, about, dict(RUN), where, why, evidence)]


def trail(v):
    """Every step in the record of a skill, in order."""
    docs = {}
    try:
        for r in v.db.execute("SELECT kind, id, data FROM docs"):
            x = json.loads(r["data"])
            if isinstance(x, dict):
                docs[f"{r['kind']}:{r['id']}"] = x
    except Exception:       # noqa: BLE001    this record keeps no documents
        pass
    out, home = [], os.path.basename(next((r["file"] for r in v.db.execute("PRAGMA database_list")), "") or "record")
    for r in v.db.execute("SELECT * FROM history ORDER BY n"):
        d = json.loads(r["detail"]) if (r["detail"] or "").startswith("{") else {}
        x = docs.get(r["about"], {})
        place = next((text(y.get(k)) for y in (d, x) for k in ("where", "place", "applied_in") if text(y.get(k))), "") or f"record {home}"
        why = next((text(y.get(k)) for y in (d, x) for k in ("reason", "why", "because") if text(y.get(k))), "")
        run = json.loads(r["run"] or "{}")
        if not run.get("model") and d.get("model"):
            run["model"], run["session"] = d["model"], d.get("session")
        result = next((text(d.get(k) or x.get(k)) for k in ("choice", "result", "state") if text(d.get(k) or x.get(k))), "")
        out.append(entry(r["at"], r["who"], r["kind"], r["action"] + (f": {result}" if result and len(result) < 30 else ""), r["about"], run, place, why))
    return out


def poam(t, items=None, only=None):
    """Every step on the POA&M, or the steps of some items."""
    out, title = [], {r["id"]: r for r in t.db.execute("SELECT * FROM items")}
    for r in t.db.execute("SELECT * FROM history ORDER BY n"):
        if items is not None and r["item"] not in items or only and r["n"] != only:
            continue
        it, run = title.get(r["item"]), json.loads(r["run"] or "{}")
        after = json.loads(r["after"] or "{}") if (r["after"] or "").startswith("{") else {}
        place = after.get("applied_in") or (it and (it["found_in"] or it["file"])) or "POA&M"
        out.append(entry(r["at"], r["who"], r["kind"], r["action"], f"PL-{it['id']:04d}" if it else "", run, place, r["reason"], r["evidence"], "" if r["source"] in ("stated", "import") else r["source"]))
    return out


def missing(rows):
    """What is not answered: {question: number of steps}."""
    out = {"who": sum(r["who"] == "NOT NAMED" for r in rows), "model or session of an AI": sum("NOT GIVEN" in (r["model"], r["session"]) for r in rows), "why of a decision": sum(r["decision"] and r["why"] == "NOT GIVEN" for r in rows), "why of another step": sum(not r["decision"] and r["why"] == "NOT GIVEN" for r in rows)}
    return {k: n for k, n in out.items() if n}


def person(r):
    return r["who"] + (" (human)" if r["human_or_ai"] == "human" else f" (AI, {r['model']}, session {r['session']})" if r["human_or_ai"] == "AI" else "")


def section(rows, file=None):
    """The part of a report. The same step for many things on one day is one line."""
    cell = lambda x: str(x).replace("|", "\\|").replace("\n", " ")
    out, lack = [f"## {HEAD}", "", "Every action and decision, by people and AIs. What an AI says about its model and session is stated, not proven."], missing(rows)
    if lack:
        out += ["", "**Not answered:** " + ", ".join(f"{k} in {n} step{'s' if n > 1 else ''}" for k, n in lack.items()) + "."]
    for name, some in (("Decisions", [r for r in rows if r["decision"]]), ("Actions", [r for r in rows if not r["decision"]])):
        groups = {}
        for r in some:
            groups.setdefault((r["when"][:10], person(r), r["what"], r["where"], r["how"], r["why"], r["evidence"]), []).append(r)
        out += ["", f"### {name}", ""] + (["| When | Who | What | Where | How | Why |", "|---|---|---|---|---|---|"] if groups else ["None recorded."])
        for (_, who, what, where, how, why, ev), rs in groups.items():
            about = list(dict.fromkeys(r["about"] for r in rs if r["about"]))
            much = ", ".join(about[:12]) + (f" and {len(about) - 12} more" if len(about) > 12 else "")
            out.append(f"| {rs[0]['when'][:16].replace('T', ' ')}{' to ' + rs[-1]['when'][11:16] if len(rs) > 1 and rs[-1]['when'][:16] != rs[0]['when'][:16] else ''} | {cell(who)} | {cell(what)}{': ' + cell(much) if much else ''} | {cell(where)} | {cell(how)}{'. Evidence: ' + cell(ev) if ev else ''} | {cell(why)} |")
    if file:
        out += ["", f"One line for each step, with nothing left out: `{file}`."]
    return "\n".join(out) + "\n"


def write(path, rows):
    plain = lambda x: "'" + x if isinstance(x, str) and x[:1] in "=+-@\t" and x else x       # a spreadsheet must not run it
    with open(path, "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh)
        w.writerow([c.replace("_", " ") for c in COLUMNS])
        w.writerows([[("yes" if r[c] else "") if c == "decision" else plain(r[c]) for c in COLUMNS] for r in rows])


def traced(f):
    """For every function that writes a report or files for another skill: the six answers go with it."""
    @functools.wraps(f)
    def run(v, *args, **k):
        folder = next((x for x in reversed(args) if isinstance(x, (str, os.PathLike))), None) or next((x.out for x in args if text(getattr(x, "out", None))), None)
        look = lambda: {n: os.stat(os.path.join(folder, n)).st_mtime_ns for n in os.listdir(folder)} if folder and os.path.isdir(folder) else {}
        before = look()
        got = f(v, *args, **k)
        new = [n for n, t in look().items() if before.get(n) != t]
        if not new:
            return got
        rows, base = trail(v), next((n[:-len("-report.md")] for n in new if n.endswith("-report.md")), None)
        name = f"{base}-attribution.csv" if base else "attribution.csv"
        write(os.path.join(folder, name), rows)
        for n in new:
            path = os.path.join(folder, n)
            if n.endswith("-report.md"):
                with open(path, encoding="utf-8") as fh:
                    have = f"## {HEAD}\n" in fh.read()
                if not have:
                    with open(path, "a", encoding="utf-8") as fh:
                        fh.write("\n" + section(rows, name))
            elif n.endswith("-report.json"):
                with open(path, encoding="utf-8") as fh:
                    d = json.load(fh)
                if isinstance(d, dict):
                    with open(path, "w", encoding="utf-8") as fh:
                        json.dump(dict(d, attribution=rows, not_answered=missing(rows)), fh, indent=2, ensure_ascii=False)
        return got
    return run


def find(x):
    """Every trail inside a JSON file."""
    if isinstance(x, dict):
        for k, y in x.items():
            if k in ("attribution", "handed_over"):
                yield from (y if isinstance(y, list) else [y])
            else:
                yield from find(y)
    elif isinstance(x, list):
        for y in x:
            yield from find(y)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=("show", "missing"))
    ap.add_argument("files", nargs="+")
    a = ap.parse_args()
    rows = []
    try:
        for f in a.files:
            with open(f, encoding="utf-8") as fh:
                got = list(find(json.load(fh)))
            if not got:
                print(f"NO TRAIL in {f}")
            rows += [dict({c: "" for c in COLUMNS}, **r) for r in got]
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    rows.sort(key=lambda r: r["when"])
    lack = missing(rows)
    if a.action == "show":
        print(section(rows))
    else:
        print(", ".join(f"{k}: {n}" for k, n in lack.items()) or f"{len(rows)} steps, and every question is answered")
    return int(bool(lack or not rows))


if __name__ == "__main__":
    sys.exit(main())
