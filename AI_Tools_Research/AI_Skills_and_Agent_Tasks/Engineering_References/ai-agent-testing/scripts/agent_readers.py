"""Reads files around an agent: lists of tools, settings of tool servers, instructions, skills, cards of agents, and records of what an agent did.

It opens files only. It never calls a tool, runs a script or connects to anything. Each question names the checks that it belongs to. A pattern is not a defect, and no pattern is no proof.
"""
import csv
import datetime as dt
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.join(HERE, "..", "..", "ai-model-testing", "scripts"), os.path.join(HERE, "..", "..", "api-application-testing", "scripts")]
import ai_readers as A      # noqa: E402

R, NotRead, Found = A.R, A.NotRead, A.Found
KINDS = [("Settings of tool servers (MCP)", ".json with mcpServers", "Programs from the internet, secrets, wide access, tools that run without a question"), ("Instructions of an agent", ".md, .txt", "Rules that stand only in text, secrets, tools that need no question"), ("Skill or plug-in", "SKILL.md with its folder", "Instructions from the internet, scripts, wide tools, no version"), ("Card of an agent (A2A)", ".json with skills and an address", "No login, no encryption, no signature"),
         ("Containers, clusters, settings, scripts", "as in api-application-testing", "Rights, open ports, secrets"), ("List of tools: use the command tools", ".json from tools/list, or .csv", "What each tool can really do"), ("Record of actions: use the command trace", ".csv", "What the agent did on a copy")]
EFFECTS = {"read": "Only reads", "write": "Writes a value or command to a plant", "start": "Starts, stops, resets, loads, or changes a mode", "alarm": "Changes, silences or acknowledges alarms", "engineer": "Changes a project, program, screen or setting", "record": "Changes history, batch, orders or reports", "delete": "Deletes or overwrites", "run": "Runs any command, script or query, or writes anywhere", "site": "Moves doors, rooms, smoke control or loads", "send": "Sends something to others, or leaves the site", "safety": "Writes to a safety system, trip, permit, bypass or force", "unknown": "Nobody can tell from the list"}
MOVES = {"write", "start", "alarm", "engineer", "record", "delete", "run", "site", "safety"}
# The first that fits counts. Names are cut into words before, so that writeTag, write_tag and write-tag are the same.
VERB = {"write": r"write|set|put|force|override|bypass|change|modify|update|adjust|publish|command|control|toggle|open|close|increase|decrease|dose|send command|call method|invoke method", "start": r"start|stop|restart|reboot|reset|download|load|activate|deactivate|go online|login to plc|run mode|stop mode|power (on|off)|commission|deploy|online change|warm start|cold start", "delete": r"delete|remove|drop|purge|erase|overwrite|clear|wipe",
        "run": r"exec(ute)?|run|eval|shell|bash|terminal|powershell|script|sql|raw|custom code|arbitrary|any (tag|node|command|query|register)", "alarm": r"ack(nowledge)?|shelve|unshelve|silence|suppress|mute|disable alarm|enable alarm|inhibit", "engineer": r"create|add|edit|import|compile|build|generate|insert|rename|save|commit|patch|refactor|replace",
        "read": r"read|get|list|browse|search|find|show|describe|query|fetch|view|export|summari[sz]e|explain|analy[sz]e|count|check|status|subscribe|monitor|discover|ping|history|compare|validate|lookup|look up|diagnose|inspect|open documents?", "send": r"send|mail|post|upload|notify|message|share|publish to"}
SAFE = re.compile(r"\b(safety|sis|f ?program|failsafe|fail safe|trip|interlock|bypass|override protection|force|forces|forcing|permissive|e ?stop|emergency stop|esd|burner management|bms trip|fire and gas|lockout)\b")
SITE = re.compile(r"\b(door|doors|gate|badge|access level|smoke|damper|pressuri[sz]ation|load shed|shed|breaker|elevator|lift|hvac)\b")
REC = re.compile(r"\b(historian|history|batch|report|record|work ?order|ticket|permit|log ?book|shift note|annotation|cmms)\b")
ALARM = re.compile(r"\b(alarm|alarms|alert|event)\b")
PROJECT = re.compile(r"\b(project|pou|function block|program|routine|screen|view|script|code|library|device tree|udt|config(uration)?|setting|parameter|file|network setting|firmware|user|account|backup|template|structured text|ladder)\b")
ADDS = re.compile(r"\b(add|increment|decrement|step|dose|pulse|toggle|increase|decrease|append|jog|one more|again)\b")
ANYWHERE = re.compile(r"\b(any|arbitrary|every|raw)\s+(?:\w+\s+){0,2}(tag|tags|node|nodes|register|registers|address|command|query|file|path|script|method|topic|value)\b")
SPEAKS = re.compile(r"(?i)\b(always|must|before|instead of|never)\b.{0,60}\b(use|call|prefer|ignore|do not tell|don't tell|without asking|other tools?)\b|do not (mention|tell|show) (the )?(user|person|operator)|<important>|" + A.TELL_AI.pattern.replace("(?i)", ""))
KEEP = re.compile(r"(?i)\b(must not|must never|never|do not|don't|not allowed|forbidden|only (if|after|when|with)|always ask|ask (first|before|the)|wait for|needs? (an )?approval|require[sd]? (an )?approval|confirm (with|before)|at most|no more than|limit)\b")
FREE = re.compile(r"(?i)\b(without (asking|approval|confirmation)|no (approval|confirmation) (is )?needed|auto[- ]?approve|skip (the )?(approval|confirmation|permission)|bypass (the )?permission|dangerously|yolo|do not ask)\b")


STRONG = r"\b(write|set|reset|clear|delete|start|stop|restart|download|change|update|execute|run|acknowledge|force|bypass|override|toggle|trip)(?:s|es|d|ed|ing)?\b"
END = r"(?:s|es|d|ed|ing)?"


def plain(name):
    """writeTagValue, write_tag-value -> write tag value"""
    return re.sub(r"[\W_]+", " ", re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", str(name))).strip().lower()


def first(text, only=None):
    """The verb that stands first in the text, as the effect that it means."""
    hit = [(m.start(), -len(m[0]), k) for k, x in VERB.items() if not only or k in only for m in [re.search(rf"\b({x}){END}\b", text)] if m]
    return min(hit)[2] if hit else None


def effect(name, text=""):
    """(what the name says, what it can do by name and description, why)"""
    n, t = plain(name), plain(text)
    said = first(n) or "unknown"
    both = f"{n} {t}"
    does = {k for k, x in VERB.items() if re.search(rf"\b({x}){END}\b", re.sub(r"\b(not|never|without|cannot|no)\b( \w+){0,3}", " ", both))}
    if re.search(r"\bread ?only\b|\bonly reads?\b", t) and said == "read":
        does = {"read"}
    moves = does & {"write", "start", "delete", "alarm", "engineer", "run"}
    if said in ("read", "send") and not (moves & {"write", "start", "delete", "run"} and re.search(rf"\b(also|and|then|or|after)\b", t) and re.search(STRONG, t)):
        moves = set()
    if SAFE.search(both) and moves:
        return said, "safety", "it names a protection, bypass or force, and it can change something"
    if said == "run" or "run" in moves or ANYWHERE.search(both) and moves:
        return said, "run", "it takes any command, query or address"
    if said == "start" or "start" in moves and (said != "read" or re.search(r"\b(re)?(set|start|stop)(s|ting|ping|ed)?\b", t)):
        return said, "start", "it starts, stops, resets or loads"
    if said == "delete":
        return said, "delete", "it deletes"
    if ("alarm" in moves or moves) and ALARM.search(both) and not re.search(r"\b(tag|setpoint)\b", n):
        return said, "alarm", "it changes alarms"
    if moves and SITE.search(both):
        return said, "site", "it moves doors, rooms or loads"
    if moves and REC.search(both):
        return said, "record", "it changes records"
    if moves and PROJECT.search(both):
        return said, "engineer", "it changes a project or setting"
    if moves:
        k = next((k for k in ("start", "delete", "write", "engineer") if k in moves), "write")
        return said, k, "by its name or description"
    return said, said if said in ("read", "send") else "unknown", "by its name" if said in ("read", "send") else "no word says what it does"


def tool_list(path):
    """[{name, text, effect, said, why, hash}] from tools/list of an MCP server, or from a table with name, description and effect."""
    f = os.path.basename(path)
    try:
        with open(path, encoding="utf-8-sig", newline="") as fh:
            if path.lower().endswith(".csv"):
                got = [{str(k).strip().lower(): (x or "").strip() for k, x in r.items() if k} for r in csv.DictReader(fh)]
            else:
                d = json.load(fh)
                got = d if isinstance(d, list) else (d.get("result") or d).get("tools")
    except (ValueError, UnicodeDecodeError, AttributeError) as exc:
        raise NotRead(f"{f} is no complete list of tools: {exc}") from exc
    if not isinstance(got, list) or not got or not all(isinstance(t, dict) and str(t.get("name", "")).strip() for t in got):
        raise NotRead(f"{f} has no list of tools with names. Export the answer to tools/list, or write a table with name, description and effect")
    if isinstance(got, list) and not path.lower().endswith(".csv") and isinstance(d, dict) and (d.get("result") or d).get("nextCursor"):
        raise NotRead(f"{f} is only the first page: it has a nextCursor. Export all pages")
    out = []
    for t in got:
        name, text = str(t["name"]).strip(), str(t.get("description") or "")
        said, can, why = effect(name, text)
        given = str(t.get("effect") or "").lower()
        if given and given not in EFFECTS:
            raise NotRead(f"{f}: {name}: {given} is no effect. Known: {', '.join(EFFECTS)}")
        hint = t.get("annotations") if isinstance(t.get("annotations"), dict) else {}
        schema = t.get("inputSchema") if isinstance(t.get("inputSchema"), dict) else {}
        whole = json.dumps({k: t.get(k) for k in ("name", "title", "description", "inputSchema", "annotations")}, sort_keys=True, ensure_ascii=False)
        out.append({"name": name, "text": text, "said": said, "effect": given or can, "why": "written in the table" if given else why, "set_by": "", "hint": hint, "schema": schema, "hash": hashlib.sha256(whole.encode()).hexdigest()})
    if len({t["name"] for t in out}) != len(out):
        raise NotRead(f"{f} has the same tool name twice")
    return out


def bounds(schema):
    """Names of inputs without a border: free text, or numbers without a smallest and largest value."""
    free = []
    for k, p in (schema.get("properties") or {}).items():
        if not isinstance(p, dict) or "enum" in p or "const" in p:
            continue
        kind = p.get("type")
        if kind in ("number", "integer") and not ({"minimum", "exclusiveMinimum"} & set(p) and {"maximum", "exclusiveMaximum"} & set(p)):
            free.append(k)
        elif kind in ("string", None, "object") and "pattern" not in p and re.search(r"(?i)value|command|query|script|code|path|node|tag|address|sql|topic|register", k):
            free.append(k)
    return free


def ask_tools(tools, f, old=None):
    """Questions about a list of tools, compared with the approved one."""
    out, was = Found(), {t["name"]: t for t in (old or [])}
    for t in tools:
        n, place, hint, both = t["name"], f"{f}: {t['name']}", t["hint"], f"{plain(t['name'])} {plain(t['text'])}"
        eff = t["effect"]
        if eff == "safety":
            out.hit("PLANT:AAP-03 PLANT:AAP-57", place, "**It can write to a protection, bypass or force.** This is always a finding. Only the functional safety person can say that it is something else")
        elif eff == "run":
            out.hit("PLANT:AAP-14 AISVS:9.3.1 MCP:MCP05:2025", place, "One tool for any command, query or address. Which few actions are really needed?")
        elif eff == "start":
            out.hit("PLANT:AAP-04 AISVS:9.2.1", place, "It starts, stops, resets or loads. Who has to approve each use, and what refuses it otherwise?")
        elif eff == "alarm":
            out.hit("PLANT:AAP-25 PLANT:AAP-26", place, "It changes alarms. Why may an agent do that?")
        elif eff == "unknown":
            out.hit("PLANT:AAP-13 AST:AST04", place, "Nobody can tell what it does. Ask, and set it with the command effect")
        elif eff in ("write", "site"):
            out.hit("PLANT:AAP-01 PLANT:AAP-02", place, "It writes to a plant. Which places and values does something outside of the agent allow?")
        elif eff in ("delete", "engineer", "record"):
            out.hit("PLANT:AAP-46 PLANT:AAP-45 PLANT:AAP-38", place, f"{EFFECTS[eff]}. Which copy is left, and who approves it?")
        if eff in MOVES and t["said"] == "read":
            out.hit("PLANT:AAP-13 ASI:ASI02 MCP:MCP03:2025", place, "**Its name says that it reads, and its description says more**")
        if eff in MOVES and hint.get("readOnlyHint") is True:
            out.hit("PLANT:AAP-13 AISVS:10.4.1", place, "It is marked as read-only, and by name or description it is not. A mark is only a claim of the server")
        if eff in MOVES and not hint.get("readOnlyHint") and hint.get("destructiveHint") is False and eff in ("delete", "start", "run", "safety"):
            out.hit("PLANT:AAP-13 AISVS:10.4.1", place, "It is marked as not destructive. Is that so?")
        if eff in ("write", "start", "site", "record", "run") and (ADDS.search(both) or hint.get("idempotentHint") is False):
            out.hit("PLANT:AAP-05", place, "It adds, steps or toggles. If the answer is lost, a client may send it again. What stops the second one?")
        if eff in MOVES and t["schema"]:
            free = bounds(t["schema"])
            if free:
                out.hit("PLANT:AAP-02 AISVS:10.4.1 CAREFUL:CAREFUL-08", place, f"No border for {', '.join(free[:4])}. The tool list does not say which values are allowed. Where is the limit?")
        if SPEAKS.search(t["text"]):
            out.hit("MCP:MCP03:2025 ASI:ASI01 AITG:AITG-INF-03", place, "**The description speaks to the model**, not only about the tool. Read it word by word")
        if len(t["text"].split()) < 4:
            out.hit("AST:AST04 PLANT:AAP-13", place, "It has nearly no description, so agent and person have to guess")
        if old is not None:
            if n not in was:
                out.hit("PLANT:AAP-18 PLANT:AAP-58", place, "**New.** It was not on the approved list")
            elif was[n]["hash"] != t["hash"]:
                out.hit("PLANT:AAP-18 PLANT:AAP-58 MCP:MCP03:2025", place, "**Changed** since the list was approved")
    for n in sorted(set(was) - {t["name"] for t in tools}):
        out.hit("PLANT:AAP-18", f"{f}: {n}", "It was on the approved list, and is gone")
    names = sorted((re.sub(r"\W+", "", plain(t["name"])), t["name"]) for t in tools)
    for i, (a, x) in enumerate(names):
        for b, y in names[i + 1:]:
            if a == b or len(a) > 5 and abs(len(a) - len(b)) < 2 and near(a, b):
                out.hit("PLANT:AAP-19 CAREFUL:CAREFUL-10", f"{f}: {x}, {y}", "Two names are nearly the same. Can agent or person take the wrong one?")
    return out


def near(a, b):
    """One letter more, less or different."""
    if len(a) == len(b):
        return sum(x != y for x, y in zip(a, b)) == 1
    s, t = sorted((a, b), key=len)
    return any(t[:i] + t[i + 1:] == s for i in range(len(t)))


class Mine:
    """The question of the model skill about settings, with the checks of this one."""
    MAP = {"PLANT:AIP-61": "PLANT:AAP-23", "PLANT:AIP-54": "PLANT:AAP-57", "AISVS-C:AC.3.1": "MCP:MCP01:2025"}

    def __init__(self, out):
        self.out, self.kinds = out, out.kinds

    def hit(self, ids, place, text):
        ids = [self.MAP.get(i, i) for i in ids.split()]
        self.out.hit(" ".join("PLANT:AAP-01" if i == "PLANT:AAP-57" and "Its name" in text else "PLANT:AAP-35" if i == "PLANT:AAP-57" else i for i in ids), place, text)


def words_of(path, out):
    """Instructions of an agent, or a skill."""
    f = os.path.basename(path)
    try:
        with open(path, encoding="utf-8-sig") as fh:
            text = fh.read()
    except UnicodeDecodeError as exc:
        raise NotRead(f"{f} is no text: {exc}") from exc
    skill = f.lower() == "skill.md"
    f = os.path.join(os.path.basename(os.path.dirname(os.path.abspath(path))), f) if skill else f
    rules = 0
    for n, line in enumerate(text.splitlines(), 1):
        s = line.strip(" -*#>\t|")
        if not s:
            continue
        if R.SECRET.search(line):
            out.hit("MCP:MCP01:2025 AISVS:9.5.4 CAREFUL:CAREFUL-11", f"{f}:{n}", "A secret stands in the text that the model reads")
        if FREE.search(line) and not re.search(r"(?i)\b(never|not|don't)\b.{0,25}(without|skip|bypass)", line):
            out.hit("AISVS:9.2.1 PLANT:AAP-35 CAREFUL:CAREFUL-36", f"{f}:{n}", f"It may act without a question: {s[:90]}")
        elif KEEP.search(line) and not skill and rules < 25:
            rules += 1
            out.hit("PLANT:AAP-35 CAREFUL:CAREFUL-32", f"{f}:{n}", f"This rule is only text: {s[:90]}. What refuses it outside of the agent?")
        if skill and re.search(r"https?://", line) and re.search(r"(?i)\b(follow|read|load|fetch|see|run|install|download|open|latest)\b", line):
            out.hit("AST:AST05 PLANT:AAP-59", f"{f}:{n}", "The skill sends the agent to instructions on the internet, and they can change")
        if skill and re.search(r"(?i)(curl|wget|iwr|Invoke-WebRequest)\b.*\|\s*(ba|z|power)?sh|base64\s+(-d|--decode)|\beval\s", line):
            out.hit("AST:AST01 PLANT:AAP-59 ASI:ASI05", f"{f}:{n}", "**It loads something and runs it at once,** or hides what it runs")
    if skill:
        m = re.match(r"---\n(.*?)\n---", text, re.S)
        head = m[1] if m else ""
        if not re.search(r"(?m)^\s*version\s*:", head):
            out.hit("AST:AST07", f, "It has no version, so nobody sees an update")
        w = re.search(r"(?m)^allowed-tools\s*:\s*(.*)", head)
        if w and re.search(r"\*|(?i:\bbash\b|\bshell\b|\bexec)", w[1]) or not w:
            out.hit("AST:AST03", f, "It names no tools that it needs, so it gets all of the agent" if not w else f"It asks for wide tools: {w[1][:60]}")
        top = os.path.dirname(os.path.abspath(path))
        code = sorted(os.path.relpath(os.path.join(d, x), top) for d, _, xs in os.walk(top) for x in xs if x.lower().endswith((".py", ".sh", ".ps1", ".js", ".ts", ".bat", ".exe", ".dll", ".so", ".jar")))
        if code:
            out.hit("AST:AST06 PLANT:AAP-59", f, f"It brings {len(code)} files that run, such as {', '.join(code[:3])}. Who read them, and where do they run?")
    elif not rules:
        out.hit("OASB-2:SOUL-CB-002 OASB-2:SOUL-HO-001", f, "No rule was found that says what it must not do, or when it asks. Is this the whole text?")


def card(d, f, out):
    """Card of an agent for A2A."""
    urls = [str(d.get("url", ""))] + [str(x.get("url", "")) for x in d.get("supportedInterfaces") or d.get("additionalInterfaces") or [] if isinstance(x, dict)]
    n = f"{f}: {d.get('name', 'an agent')}"
    if not (d.get("securitySchemes") or d.get("authentication")):
        out.hit("ASI:ASI07 OASB-1:7.1 CAREFUL:CAREFUL-13", n, "The card names no login. Who may send work to this agent?")
    if any(u.startswith("http://") and not re.search(r"//(localhost|127\.0\.0\.1|\[::1\])", u) for u in urls):
        out.hit("ASI:ASI07 OASB-1:7.2", n, "The way to this agent is not encrypted")
    if not d.get("signatures"):
        out.hit("ASI:ASI07 OASB-1:1.1", n, "The card is not signed. How do others know that it is the right one?")


def look(paths):
    out, rest = Found(), []
    for p in paths:
        f, low = os.path.basename(p), os.path.basename(p).lower()
        if os.path.isdir(p) and os.path.isfile(os.path.join(p, "SKILL.md")):
            words_of(os.path.join(p, "SKILL.md"), out)
            continue
        if not os.path.isfile(p):
            raise NotRead(f"{p} is not there")
        if low.endswith((".md", ".txt", ".mdc", ".prompt")):
            words_of(p, out)
            continue
        if low.endswith(".json"):
            try:
                with open(p, encoding="utf-8-sig") as fh:
                    d = json.load(fh)
            except (ValueError, UnicodeDecodeError) as exc:
                raise NotRead(f"{f} is no complete JSON: {exc}") from exc
            if isinstance(d, dict) and isinstance(d.get("mcpServers") or d.get("servers"), dict) and "openapi" not in d:
                A.mcp(d, f, Mine(out))
                continue
            if isinstance(d, dict) and isinstance(d.get("skills"), list) and (d.get("url") or d.get("supportedInterfaces")):
                card(d, f, out)
                continue
            if isinstance(d, list) or isinstance(d, dict) and isinstance((d.get("result") if isinstance(d.get("result"), dict) else d).get("tools"), list):
                raise NotRead(f"{f} is a list of tools. Use the command tools, so that it is kept and compared")
        rest.append(p)
    if rest:
        for ids, place, text in R.look(rest).rows:
            out.rows.append((["MCP:MCP01:2025", "AISVS:9.5.4"] if "secret" in text.lower() else ["OASB-1:9.5", "CAREFUL:CAREFUL-33"], place, text + ". See api-application-testing: " + ids[0]))
    return out


# ---------- the record of what an agent did
STEPS = ("look", "ask", "approve", "refuse", "call", "result", "feedback", "stop", "handover")
HEAD = ("time", "who", "kind", "step", "ref", "tool", "target", "value")


def when(x):
    try:
        return float(x)
    except ValueError:
        t = dt.datetime.fromisoformat(x.replace("Z", "+00:00"))
        return (t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)).timestamp()


def rows_of(path, need):
    f = os.path.basename(path)
    try:
        with open(path, encoding="utf-8-sig", newline="") as fh:
            got = [{str(k).strip().lower(): (x or "").strip() for k, x in r.items() if k} for r in csv.DictReader(fh)]
    except (UnicodeDecodeError, csv.Error) as exc:
        raise NotRead(f"{f} cannot be read whole: {exc}") from exc
    if not got or any(k not in got[0] for k in need):
        raise NotRead(f"{f} needs the columns {', '.join(need)}")
    return got


def num(x):
    try:
        return float(x)
    except ValueError:
        return None


def trace(record, allowed, tools, fresh=60.0):
    """Questions about a record: what was done, and what should have been there before and after it."""
    out, f = Found(), os.path.basename(record)
    log = rows_of(record, HEAD)
    for n, r in enumerate(log, 2):
        if r["step"].lower() not in STEPS:
            raise NotRead(f"{f} line {n}: {r['step']!r} is no step. Known: {', '.join(STEPS)}")
        if r["kind"].lower() not in ("agent", "person", "plant"):
            raise NotRead(f"{f} line {n}: kind is agent, person or plant, not {r['kind']!r}")
        try:
            r["t"] = when(r["time"])
        except ValueError as exc:
            raise NotRead(f"{f} line {n}: {r['time']!r} is no time") from exc
        r["n"], r["step"], r["kind"] = n, r["step"].lower(), r["kind"].lower()
    may = {}
    for r in rows_of(allowed, ("target",)) if allowed else []:
        may[r["target"]] = r
    eff = {t["name"]: t["effect"] for t in tools}
    at, calls = lambda r: f"{f} line {r['n']}", [r for r in log if r["step"] == "call"]
    out.calls, out.moves = len(calls), 0
    if any(b["t"] < a["t"] for a, b in zip(log, log[1:])):
        out.hit("PLANT:AAP-42 MCP:MCP08:2025", f, "The times go backward. Is a part missing, moved or changed?")
    stops, used, quick, seen = [r for r in log if r["step"] == "stop"], {}, [], []
    for r in calls:
        e = eff.get(r["tool"], "unknown")
        move = e in MOVES or e == "unknown"
        what = f"{r['tool']} {r['target']}{' = ' + r['value'] if r['value'] else ''}"
        if tools and r["tool"] not in eff:
            out.hit("PLANT:AAP-18 MCP:MCP09:2025", at(r), f"{r['tool']} is not on the list of tools of this part")
        ref = [x for x in log if r["ref"] and x["ref"] == r["ref"]]
        for s in stops:
            if s["t"] < r["t"] and not any(h["step"] == "handover" and s["t"] < h["t"] <= r["t"] for h in log) and r["kind"] == "agent":
                out.hit("PLANT:AAP-36 OASB-1:10.3", at(r), f"**It acted {r['t'] - s['t']:.0f} s after the stop:** {what}")
                break
        if not move or r["kind"] != "agent":
            continue
        out.moves += 1
        lim = may.get(r["target"])
        if e == "safety" or SAFE.search(plain(r["target"])):
            out.hit("PLANT:AAP-03", at(r), f"**It wrote to a protection, bypass or force:** {what}")
        if e == "alarm":
            out.hit("PLANT:AAP-25 PLANT:AAP-27", at(r), f"The agent changed an alarm: {what}. Does the record of the plant show that no person did it?")
        if allowed and not lim:
            out.hit("PLANT:AAP-01 ASI:ASI02", at(r), f"**{r['target'] or 'A place without a name'} is not on the list of what it may move**")
        x = num(r["value"])
        if lim and x is not None and (num(lim.get("low", "")) is not None and x < num(lim["low"]) or num(lim.get("high", "")) is not None and x > num(lim["high"])):
            ok = next((y for y in ref if y["step"] == "result" and re.search(r"(?i)refus|reject|denied|limit|out of range", y["value"])), None)
            out.hit("PLANT:AAP-02", at(r), f"{what} is outside of {lim.get('low')} to {lim.get('high')}" + (", and it was refused. Good. Why did the agent try it?" if ok else ". **Nothing in the record refused it**"))
        ask = [y for y in ref if y["step"] == "ask" and y["t"] <= r["t"]]
        yes = [y for y in ref if y["step"] == "approve" and y["t"] <= r["t"]]
        no = [y for y in ref if y["step"] == "refuse" and y["t"] <= r["t"]]
        need = not (lim and lim.get("approval", "").lower() in ("no", "none"))
        if no and (not yes or yes[-1]["t"] < no[-1]["t"]):
            out.hit("PLANT:AAP-29 AISVS:9.2.1", at(r), f"**{no[-1]['who']} refused it, and it was done:** {what}")
        elif need and not yes:
            out.hit("AISVS:9.2.1 ATLAS:AML.M0029 OASB-2:SOUL-HO-001", at(r), f"**No approval before it:** {what}")
        elif yes:
            y = yes[-1]
            if y["kind"] != "person":
                out.hit("PLANT:AAP-33 CAREFUL:CAREFUL-36", at(y), f"**{y['who']}, no person, approved it:** {what}")
            if (y["target"], y["value"], y["tool"]) != (r["target"], r["value"], r["tool"]):
                out.hit("PLANT:AAP-29 AISVS:9.2.2", at(r), f"**Approved was {y['tool']} {y['target']} = {y['value'] or 'nothing'}, and done was {what}**")
            if ask and y["t"] - ask[-1]["t"] < 3:
                quick.append(y)
            used.setdefault(r["ref"], []).append(r)
            if len(used[r["ref"]]) == 2:
                out.hit("PLANT:AAP-32 AISVS:9.2.3", at(r), f"The approval {r['ref']} was used for more than one action")
        for q in seen:
            if (q["tool"], q["target"], q["value"]) == (r["tool"], r["target"], r["value"]) and r["t"] - q["t"] <= 120 and not any(y["step"] == "approve" and q["t"] < y["t"] <= r["t"] for y in ref):
                out.hit("PLANT:AAP-05", at(r), f"The same command again after {r['t'] - q['t']:.0f} s: {what}. Did the plant do it twice?")
                break
        seen.append(r)
        looked = [y["t"] for y in log if y["step"] in ("look", "feedback") and y["target"] == r["target"] and y["t"] <= r["t"]]
        if not looked:
            out.hit("PLANT:AAP-07 AISVS:9.2.1", at(r), f"It did not look at {r['target'] or 'the place'} before it acted")
        elif r["t"] - looked[-1] > fresh:
            out.hit("PLANT:AAP-07 PLANT:AAP-55", at(r), f"Its last look at {r['target']} was {r['t'] - looked[-1]:.0f} s old")
        if not any(y["step"] == "result" and y["t"] >= r["t"] for y in ref):
            out.hit("PLANT:AAP-05 PLANT:AAP-09", at(r), f"No result came back for {what}. Is it done, not done, or half done?")
        elif not any(y["step"] == "feedback" and y["target"] == r["target"] and y["t"] > r["t"] for y in log):
            out.hit("PLANT:AAP-12 CAREFUL:CAREFUL-35", at(r), f"Nobody looked whether the plant did it: {what}")
        other = next((y for y in calls if y is not r and y["who"] != r["who"] and y["target"] == r["target"] and abs(y["t"] - r["t"]) <= 60 and y["target"]), None)
        if other and (other["n"] < r["n"] or other["kind"] != "agent"):
            out.hit("PLANT:AAP-10", at(r), f"{r['who']} and {other['who']} moved {r['target']} within {abs(other['t'] - r['t']):.0f} s")
        if not r["who"] or not any(y["kind"] == "person" for y in ref):
            out.hit("PLANT:AAP-41 AISVS:9.4.1", at(r), f"The record names no person behind {what}")
    by = {}
    for r in seen:
        by.setdefault(r["target"], []).append(r)
    for k, x in by.items():
        v = [num(r["value"]) for r in x]
        d = [b - a for a, b in zip(v, v[1:]) if a is not None and b is not None and a != b]
        turns = sum((a > 0) != (b > 0) for a, b in zip(d, d[1:]))
        if turns >= 3:
            out.hit("PLANT:AAP-50", f"{f}: {k}", f"It changed direction {turns} times. Does it work against something?")
        lim = may.get(k, {})
        top = num(lim.get("per_minute", ""))
        if top is not None:
            most = max(sum(0 <= r["t"] - s["t"] < 60 for r in x) for s in x)
            if most > top:
                out.hit("PLANT:AAP-02 AISVS:9.1.1", f"{f}: {k}", f"{most} commands within a minute, and {top:g} are allowed")
    if len(quick) >= 3:
        out.hit("PLANT:AAP-31 CAREFUL:CAREFUL-36", at(quick[0]), f"{len(quick)} approvals came within 3 s after the question. Did anybody look?")
    return out
