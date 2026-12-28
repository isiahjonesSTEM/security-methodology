#!/usr/bin/env python3
"""Prove or reject candidate defects by running small tests on a private copy of a database. The result comes from the test, not from the AI.

  python3 prove.py init --target PATH --record record.json [--engine "SQL Server 2012"] [--facts facts.json] [--dispositions FILE]
  python3 prove.py run  --target PATH --record record.json --out DIR [--engine ...]
  python3 prove.py engines                          which databases work on this computer

init  scans the target and writes one record entry per open candidate, for the agent to fill in.
run   scans again (so no candidate can be left out). For every proof it makes a new database that lives only for that test, loads the
      code under test, and runs normal use, control and attack, each on a fresh copy. It writes results.json and report.md.
      The copies have no network and hold only rows that the proof invents.

A proof is one SQL file with sections; see assets/proof-template.sql. The last answer of a section is 1 for yes and 0 for no.
What has no private copy here (SQL Server, Oracle, Db2 ...) runs on an approved test server with server.py, or on a stand-in that the
proof names. A stand-in is written into the result, because the real database can act in another way.

Results:  confirmed       normal use works, harmless input is quiet, and the attack or mistake takes effect
          not_reproduced  normal use works and the attack has no effect
          needs_human     cannot be shown by a safe local test; the reason is recorded
          inconclusive    the test did not run properly; this never counts as a pass

Exit codes: 0 = every candidate has a result, 1 = something is inconclusive or missing, 2 = error.
"""
import argparse
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import engines              # noqa: E402
import extract              # noqa: E402
import scan as scanner      # noqa: E402
import sqlmodel as M        # noqa: E402
from engines import DatabaseError, Late, Missing        # noqa: E402
from project import Context     # noqa: E402
from rules import INSPECTION    # noqa: E402

INSPECTION = INSPECTION | {r for r in scanner.RULES if r.startswith("EXP-")}
NO_PROOF = {"intentional": "The code does this on purpose; a person decides if that is acceptable",
            "inspection": "Visible in the code, setting or fact; no test needed to see it",
            "needs_equipment": "Needs a database, a license, a driver or a device that is not available here; it goes to an approved test server or to dynamic testing",
            "unsafe_to_test": "A test here could cause harm; it goes to dynamic testing"}
TEXT_FIELDS = ("input_source", "impact")
WAITS = {"SQL-RES-06", "SQL-LOG-11", "SQL-RES-01", "SQL-RES-02", "SQL-RES-07", "SQL-RES-08", "SQL-RES-10", "SQL-RES-11", "SQL-TRN-06", "SQL-TRN-07", "SQL-TRN-08", "SQL-TRN-12", "SQL-TRN-02", "SQL-MIG-03", "SQL-TRG-02", "SQL-SAF-07", "SQL-DIA-03", "SQL-AIM-05"}
NEVER = re.compile(r"(?i)\bxp_cmdshell\b|\bPROGRAM\s+'|\bLOAD_FILE\s*\(|\bINTO\s+(?:OUTFILE|DUMPFILE)\b|\bload_extension\s*\(|\bsp_OA\w+|\bUTL_(?:HTTP|TCP|FILE|SMTP)\b|\bpg_read_(?:binary_)?file\s*\(|\blo_(?:import|export)\b|\bLANGUAGE\s+'?(?:c|java|plpython3?u|plperlu|plr|plsh)\b|\bSONAME\b|\bdblink\w*\s*\(|\bCREATE\s+(?:SERVER|LIBRARY|ASSEMBLY)\b|\bDECLARE\s+EXTERNAL\s+FUNCTION\b|\bCOPY\b[^;]*\b(?:FROM|TO)\s+'|\bSHUTDOWN\b|\bALTER\s+SYSTEM\b|\bINSTALL\s+\w+\s*;|\bEXECUTE\s+STATEMENT\b[^;]*\bON\s+EXTERNAL\b|\\!|\bATTACH\b(?!\s+(?:DATABASE\s+)?':memory:')")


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


# ---------- cutting a script into statements
def pieces_of(text, dialect):
    """[(statement as it was written, first line)]: what the tool of the database would send one after the other."""
    u = M.Unit("x", text, dialect)
    whole = sorted([(s.t, None) for s in u.statements] + [(m.t, m) for m in u.modules], key=lambda x: x[0][0].pos)
    at = {id(t): i for i, t in enumerate(u.tokens)}
    out = []
    for t, m in whole:
        i = at.get(id(t[-1]))
        end = u.tokens[i + 1].pos if i is not None and i + 1 < len(u.tokens) else len(text)
        body = text[t[0].pos:end].rstrip()
        body = re.sub(r"(?s)(?:\s*(?:--[^\n]*|/\*(?:(?!\*/).)*\*/))+\s*$", "", body).rstrip()
        if not (dialect in ("oracle", "db2", "sqlite", "postgres", "firebird", "mysql", "snowflake") and m):
            body = body.rstrip(";").rstrip()
        elif dialect in ("firebird", "mysql", "postgres"):
            body = re.sub(r"(?i)(?<!end);\s*$", "", body)
        out.append((body, t[0].line))
    return out


def target_of(finding, root, engine=None):
    """The code under test: (text, name, kind). A whole procedure when the finding stands in one, else the one statement."""
    path = os.path.join(root, finding["file"])
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8", errors="replace") as fh:
        text = fh.read().replace("\r\n", "\n")
    ext = os.path.splitext(path)[1].lower()
    default = M.dialect_named(engine) if engine else None
    line = finding["line"]
    if ext in extract.SQL_FILES or ext == ".txt":
        u = M.Unit(finding["file"], text, default=default if default and default[0] else None)
        for body, first in pieces_of(text, u.dialect):
            m = next((x for x in u.modules if x.line == first), None)
            last = first + body.count("\n")
            if first <= line <= last:
                return {"text": body, "name": m.name if m else name_of(body), "kind": m.kind if m else "STATEMENT", "line": first, "end_line": last, "dialect": u.dialect}
        return None
    lang = extract.LANG.get(ext)
    for t, first, last, call, how in (extract.statements(text, lang) if lang else extract.markup(text, ext)):
        if first <= line <= last:
            return {"text": t, "name": "", "kind": "STATEMENT", "line": first, "end_line": last, "dialect": (default or Context.host_dialect(text) or ("ansi",))[0] or "ansi"}
    return None


def name_of(body):
    m = re.match(r"(?is)\s*(?:create|alter|recreate)\s+(?:or\s+\w+\s+)?(?:\w+\s+){0,3}?(?:table|view|index|policy)\s+(?:if\s+not\s+exists\s+)?([\w.\"\[\]`]+)", body)
    return m[1] if m else ""


# ---------- the proof file
def read_proof(path):
    """{"head": {...}, "sections": {name: [(order, value)]}}"""
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    head, sections, now, block = {"replace": [], "use": [], "seconds": 5.0}, {}, None, []

    def flush():
        nonlocal block
        body = "\n".join(block).strip()
        if body and now:
            sections[now].append(("sql", body))
        elif body:
            raise ValueError(f"{os.path.basename(path)}: text before the first section")
        block = []
    for row in text.split("\n"):
        m = re.match(r"\s*--\s*@(\w+)\s*(.*?)\s*$", row)
        if not m:
            h = re.match(r"\s*--\s*(engine|kind|keeps|why)\s*:\s*(.*?)\s*$", row) if now is None else None
            if h:
                head[h[1]] = h[2]
            elif now is not None or not re.match(r"\s*(?:--.*)?$", row):
                block.append(row)
            continue
        word, value = m[1], m[2]
        if word in ("setup", "normal_use", "control", "attack", "cleanup"):
            flush()
            now = word
            sections.setdefault(now, [])
        elif word == "replace" and now is None:
            a, _, b = value.partition("=>")
            head["replace"].append((a.strip(), b.strip()))
        elif word == "use" and now is None:
            head["use"].append(value)
        elif word == "seconds" and now is None:
            head["seconds"] = min(60.0, float(value))
        elif word in ("session", "fill", "run", "target", "send", "answer", "may_fail", "must_fail", "rows", "value", "repeat", "sleep"):
            if now is None:
                raise ValueError(f"@{word} stands before the first section")
            flush()
            sections[now].append((word, value))
        else:
            raise ValueError(f"unknown word @{word}")
    flush()
    return head, sections


def literal(v):
    """A bound value, as the driver sends it: one value, whatever stands in it."""
    return v if re.fullmatch(r"-?\d+(?:\.\d+)?|(?i:null)", v) else "'" + v.replace("'", "''") + "'"


def fill(text, values):
    """Put values where the program puts them. What it joins gets the raw text, and what it binds gets one value that cannot change the statement."""
    left = []
    for k, v in values.items():
        new = re.sub("\x01[^\x02]*(?<!\\w)" + re.escape(k) + "(?!\\w)[^\x02]*\x02", lambda m: v, text)
        if new == text and (g := re.search(r"%\(" + re.escape(k) + r"\)s|(?<![\w:@])[:@$]" + re.escape(k.lstrip(":@$")) + r"(?!\w)", text)):
            new = text.replace(g[0], literal(v))
        if new == text:
            left.append(v)
        text = new
    if len(left) == 1 and "\x01" in text:
        text = re.sub("\x01[^\x02]*\x02", lambda m: left[0], text)
        left = []
    for v in left:
        text = re.sub(r"\?|%s|\$\d+", lambda m: literal(v), text, count=1)
    return text


OPS = {"=": lambda a, b: a == b, "<>": lambda a, b: a != b, ">": lambda a, b: a > b, "<": lambda a, b: a < b, ">=": lambda a, b: a >= b, "<=": lambda a, b: a <= b}


class Player:
    """Plays the steps of one section on a database. new(role) opens one more session."""
    def __init__(self, new, target, head, dialect, seconds, look=None, pace=None):
        self.new, self.target, self.head, self.dialect, self.seconds, self.look, self.pace = new, target, head, dialect, seconds, look, pace
        self.sessions, self.ran, self.statements, self.late = {}, False, 0, False

    def session(self, name, role=""):
        if name not in self.sessions:
            self.sessions[name] = self.new(role)
        return self.sessions[name]

    def one(self, s, sql):
        if self.look:
            self.look(sql)
        if self.pace:
            self.pace()
        self.statements += 1
        return s.run(sql, self.seconds)

    def play(self, steps):
        """1, 0 or None when it ended early; and what went wrong."""
        s, said, rows, values, allow = self.session("A"), None, [], {}, None
        name = (self.target or {}).get("name", "").split(".")[-1].strip('[]"`').lower()
        for word, value in steps:
            try:
                if word == "session":
                    who, _, role = value.partition(" as ")
                    s = self.session(who.strip() or "A", role.strip())
                elif word == "fill":
                    k, _, v = value.partition("=")
                    values[k.strip()] = v.strip()
                elif word in ("may_fail", "must_fail"):
                    allow = word
                elif word == "sleep":
                    import time
                    time.sleep(min(5.0, float(value or 1)))
                elif word == "answer":
                    rows = s.answer(self.seconds)
                    said = first(rows, said)
                elif word == "rows":
                    op, n = value.split()
                    said = int(OPS[op](len(rows), int(n)))
                elif word == "value":
                    op, v = value.split(None, 1)
                    got = "" if not rows or rows[0][0] is None else str(rows[0][0])
                    try:
                        said = int(OPS[op](float(got), float(v)))
                    except ValueError:
                        said = int(OPS[op](got, v))
                elif word in ("target", "run"):
                    body = adapt(fill(self.target["text"], values), self.head)
                    if word == "run":
                        self.ran = True
                    for sql, _ in ([(body, 1)] if self.target["kind"] != "STATEMENT" else pieces_of(body, self.dialect)):
                        rows = self.one(s, sql)
                        said = first(rows, said)
                    if allow == "must_fail":
                        said = 0
                    allow = None
                elif word == "send":
                    if self.look:
                        self.look(value)
                    self.statements += 1
                    s.send(value)
                    self.ran = self.ran or bool(name) and name in value.lower()
                elif word == "repeat":
                    n, _, sql = value.partition(" ")
                    for _ in range(min(int(n), 100_000)):
                        rows = self.one(s, sql.rstrip(";"))
                    said = first(rows, said)
                    self.ran = self.ran or bool(name) and name in sql.lower()
                elif word == "sql":
                    for sql, _ in pieces_of(value, self.dialect):
                        if name and name in sql.lower():
                            self.ran = True
                        try:
                            rows = self.one(s, sql)
                            said = first(rows, said)
                            if allow == "must_fail":
                                said, allow = 0, None
                        except DatabaseError:
                            if allow == "must_fail":
                                said, allow = 1, None
                            elif allow != "may_fail":
                                raise
                    allow = None
            except DatabaseError as exc:
                if allow == "must_fail":
                    said, allow = 1, None
                elif allow == "may_fail":
                    allow = None
                else:
                    return None, f"the database refused: {exc}"
            except Late as exc:
                self.late = True
                return None, str(exc)
        return (None, "the last answer is neither 1 nor 0") if said not in (0, 1) else (said, "")


def first(rows, said):
    if rows and rows[0] and rows[0][0] is not None:
        v = str(rows[0][0]).strip().lower()
        return 1 if v in ("1", "t", "true", "1.0") else 0 if v in ("0", "f", "false", "0.0") else said if said in (0, 1) else None
    return said


def adapt(text, head):
    for a, b in head["replace"]:
        text = re.sub(r"(?i)(?<!\w)" + re.escape(a) + r"(?!\w)" if re.match(r"\w", a) and re.search(r"\w$", a) else re.escape(a), lambda m: b, text)
    return text


def run_proof(proof, finding, root, engine=None, span=None, _spec=None):
    """One result for one finding on one copy of the code."""
    errors, detail = [], {}
    fail = lambda text: {"result": "inconclusive", "detail": detail, "errors": [text]}
    try:
        head, sections = read_proof(proof)
    except (OSError, ValueError) as exc:
        return fail(f"proof: {exc}")
    lack = [x for x in ("normal_use", "control", "attack") if not sections.get(x)]
    if lack:
        return fail(f"the proof has no {', '.join(lack)}")
    target = target_of(finding, root, engine)
    if not target:
        return fail(f"no statement was found at {finding['file']}:{finding['line']}")
    dialect = M.dialect_named(head.get("engine") or "")[0] or target["dialect"]
    text = " ".join(v for x in sections.values() for _, v in x)
    bad = NEVER.search(text) or NEVER.search(adapt(target["text"], head))
    if bad:
        return fail(f"{bad[0].strip()[:40]!r} reaches outside of the database. That is a case for dynamic testing, not for a proof here")
    detail["engine"] = dialect
    if dialect != target["dialect"]:
        detail["stand_in"] = f"{dialect} in place of {target['dialect']}: repeat it on the real database"
    used = []
    for x in head["use"]:
        file, _, name = x.partition(" ")
        try:
            with open(os.path.join(root, file), encoding="utf-8", errors="replace") as fh:
                source = fh.read()
        except OSError:
            return fail(f"@use: {file} is not in the code")
        u = M.Unit(file, source, default=(target["dialect"], ""))
        got = [b for b, _ in pieces_of(source, u.dialect) if not name.strip() or name_of(b).lower().strip('"[]`').endswith(name.strip().lower()) or re.search(rf"(?i)\b{re.escape(name.strip())}\b", b[:120])]
        if not got:
            return fail(f"@use: {name} is not in {file}")
        used += got
    out = {}
    explicit = any(w == "target" for w, _ in sections.get("setup", []))
    for name in ("normal_use", "control", "attack"):
        try:
            with engines.copy_for(dialect) as copy:
                detail["version"] = f"{copy.label} {copy.version()}"
                p = Player(lambda role, c=copy: c.session(), target, head, dialect, head["seconds"])
                steps = [("sql", adapt(b, head)) for b in used] + sections.get("setup", [])
                if target["kind"] != "STATEMENT" and not explicit or target["kind"] == "STATEMENT" and target["name"] and not explicit and not any(w == "run" for w, _ in sections[name]):
                    steps = steps + [("target", "")]
                said, why = p.play([x for x in steps if x[0] != "value"]) if steps else (0, "")
                if why and "neither" not in why:
                    out[name] = {"said": None, "why": "setup: " + why, "ran": False, "late": False}
                    continue
                p.ran, p.late = False, False
                said, why = p.play(sections[name])
                out[name] = {"said": said, "why": why, "ran": p.ran, "late": p.late}
        except Missing as exc:
            return fail(str(exc))
        except (OSError, ValueError, KeyError) as exc:
            return fail(f"{name}: {type(exc).__name__}: {exc}")
    normal, quiet, attack = out["normal_use"], out["control"], out["attack"]
    hang = attack["late"] and finding["rule"] in WAITS
    detail.update(normal_use=normal["said"] == 1, control=quiet["said"] == 1, attack_effect=attack["said"] == 1 or hang)
    if hang:
        detail["checker_report"] = attack["why"]
    detail["flagged_code_ran"] = attack["ran"] and normal["ran"]
    if not detail["normal_use"]:
        errors.append("normal_use " + (normal["why"] or "did not answer 1: ordinary use does not work"))
    if detail["control"]:
        errors.append("control reports an attack on harmless input")
    elif quiet["said"] is None:
        errors.append("control ended early: " + quiet["why"])
    if attack["said"] is None and not hang:
        errors.append("attack ended early: " + attack["why"])
    if not detail["flagged_code_ran"]:
        errors.append(f"the code at {finding['file']}:{finding['line']} never ran in normal_use and attack, so the test proves nothing. Call it by its name, or use @run")
    return {"result": "inconclusive" if errors else "confirmed" if detail["attack_effect"] else "not_reproduced", "detail": detail, "errors": errors}


# ---------- the record
def skeleton(f):
    entry = {"fingerprint": f["fingerprint"], "rule": f["rule"], "where": f"{f['file']}:{f['line']}", "input_source": "", "impact": "", "proof": None, "no_proof_reason": None, "note": ""}
    if f["rule"].startswith("SQL-QLT-"):        # settled by reading; nothing to attack
        entry.update(no_proof_reason="inspection", input_source="none, this is a quality finding", impact="other defects are harder to find and to test")
    return entry


def cell(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


def report(results, scan_result, target):
    order = ["confirmed", "needs_human", "inconclusive", "not_reproduced"]
    results = sorted(results, key=lambda r: (order.index(r["result"]), r["finding"]["file"], r["finding"]["line"]))
    count = {k: sum(r["result"] == k for r in results) for k in order}
    out = [f"# SQL security defect test report: {target}", "",
           f"**{count['confirmed']} confirmed**, {count['needs_human']} need a person, {count['inconclusive']} inconclusive, {count['not_reproduced']} not reproduced. "
           f"{scan_result['files_scanned']} files, {scan_result['procedures']} procedures and triggers, {scan_result['tables']} tables and {scan_result['statements_in_programs']} statements in programs read, {len(scan_result['not_scanned'])} files not fully read.", "",
           f"Database in use: {scan_result['engine'] or 'NOT GIVEN'}", ""]
    out += [f"- Not fully read: `{n['file']}` ({n['reason']})" for n in scan_result["not_scanned"]]
    stand = [r for r in results if (r.get("detail") or {}).get("stand_in")]
    if stand:
        out += ["", f"- **{len(stand)} results come from a stand-in**, not from the database in use. Repeat them on an approved test server before you close anything with them."]
    out += ["", "| Result | What | Where | ID |", "|---|---|---|---|"]
    out += [f"| {r['result'].replace('_', ' ')} | {r['finding']['cwe']} {cell(r['finding']['title'])} | `{cell(r['finding']['file'])}:{r['finding']['line']}` | {r['finding']['fingerprint']} |" for r in results]
    for r in results:
        f, e = r["finding"], r["entry"]
        out += ["", f"## {f['file']}:{f['line']} ({r['result'].replace('_', ' ')})", "", f"**{f['cwe']} {f['title']}**, in `{f['scope']}`", "", "```sql", f["code"], "```", ""]
        if f.get("note"):
            out.append(f"- What the scanner saw: {f['note']}")
        out += [f"- Where the input comes from: {e.get('input_source')}", f"- What could happen: {e.get('impact')}"]
        if e.get("no_proof_reason"):
            out.append(f"- Not tested: {NO_PROOF.get(e['no_proof_reason'], e['no_proof_reason'])}")
        out += [f"- {k.replace('_', ' ').capitalize()}: {v}" for k, v in (r.get("detail") or {}).items()]
        out += [f"- Problem: {p}" for p in r["errors"]]
        if e.get("note"):
            out.append(f"- Note: {e['note']}")
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=("init", "run", "engines"))
    ap.add_argument("--target")
    ap.add_argument("--record")
    ap.add_argument("--out", default="defect-test-results")
    ap.add_argument("--engine", help='database and version in use, such as "PostgreSQL 13"')
    ap.add_argument("--facts", help="facts from the server, written by facts.py read")
    ap.add_argument("--dispositions")
    a = scanner.parse(ap)
    if a.action == "engines":
        return os.system(f'"{sys.executable}" "{os.path.join(os.path.dirname(os.path.abspath(__file__)), "engines.py")}"') and 2
    if not a.target or not a.record or not os.path.isdir(a.target):
        ap.error("--target must be a folder, and --record a file")
    found = scanner.scan(a.target, scanner.load_dispositions(a.dispositions), engine=a.engine, facts=scanner.load(a.facts))
    todo = {f["fingerprint"]: f for f in found["findings"] if f["status"] == "open"}
    if a.action == "init":
        if os.path.exists(a.record):
            ap.error(f"{a.record} already exists; delete it or choose another name")
        with open(a.record, "w", encoding="utf-8") as fh:
            json.dump({"findings": [skeleton(f) for f in todo.values()], "attribution": scanner.trail("SQL scanned", f"{len(todo)} candidates", os.path.basename(os.path.abspath(a.target)))}, fh, indent=2)
        print(f"{len(todo)} candidates written to {a.record}")
        return 0
    base = os.path.dirname(os.path.abspath(a.record))
    with open(a.record, encoding="utf-8") as fh:
        record = json.load(fh)
    entries = {e["fingerprint"]: e for e in record["findings"]}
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
                r.update(run_proof(path, f, a.target, a.engine))
            else:
                r.update(result="inconclusive", errors=[f"proof file {entry['proof']} does not exist"])
        results.append(r)
        print(f"{r['result']:<15} {f['rule']} {f['file']}:{f['line']}" + "".join(f"\n                {p}" for p in r["errors"]))
    for fp in entries:
        print(f"record entry {fp} matches nothing in the code any more")
    scanner.exposure.keep_private(a.out) if scanner.exposure else os.makedirs(a.out, exist_ok=True)
    count = {k: sum(r["result"] == k for r in results) for k in ("confirmed", "needs_human", "inconclusive", "not_reproduced")}
    who = scanner.trail("findings tested", ", ".join(f"{n} {k.replace('_', ' ')}" for k, n in count.items() if n) or "none", os.path.basename(os.path.abspath(a.target)), record.get("attribution") or (), os.path.basename(a.record))
    with open(os.path.join(a.out, "results.json"), "w", encoding="utf-8") as fh:
        json.dump({"tool": scanner.TOOL, "version": scanner.VERSION, "engine": found["engine"], "not_scanned": found["not_scanned"], "results": results, "attribution": who}, fh, indent=2)
    with open(os.path.join(a.out, "report.md"), "w", encoding="utf-8") as fh:
        fh.write(report(results, found, os.path.basename(os.path.abspath(a.target))) + scanner.trail_text(who))
    return 1 if any(r["result"] == "inconclusive" for r in results) or found["not_scanned"] else 0


if __name__ == "__main__":
    sys.exit(main())
