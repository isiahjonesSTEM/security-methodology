"""Prepares and starts proofs in the two engines beside .NET: LibreOffice for VBA and Visual Basic 6 code, and the script host for VBScript.
The code under test goes in as a copy: a mark before each statement, stand-ins for what is outside (Windows calls, controls, sheets, message boxes, other programs),
and nothing else changed. A command is never started; it is written down, and the proof can look at it."""
import atexit
import copy
import functools
import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile
from xml.sax.saxutils import escape

import vbfiles
import vbmodel

HERE = os.path.dirname(os.path.abspath(__file__))
BASIC = {"boolean", "byte", "integer", "long", "single", "double", "currency", "date", "string", "variant", "object", "collection", "decimal"}
ANSWERS = {"shell": "ProofShell", "msgbox": "ProofMsgBox", "inputbox": "ProofInputBox", "sendkeys": "ProofSendKeys"}
OUTSIDE = {"createobject", "getobject", "appactivate", "savesetting", "getsetting", "deletesetting", "getallsettings", "loadpicture"}
PAD = {"msgbox": 3, "inputbox": 3}
PADDOT = {"run": 3, "shellexecute": 5}
PAGE = {"response": "ProofResponse", "request": "ProofRequest", "server": "ProofServer", "session": "ProofSession", "application": "ProofApplication"}

# where LibreOffice or the script host of Wine calculates in another way than Microsoft: no effect here says nothing about the real product
DIFFERENT = {"VB-NUM-01": "steps of a calculation with Integer do not overflow here", "VB-TIM-10": "steps of a calculation with Long do not overflow here", "VB-NUM-05": "decimal numbers that are almost equal count as equal here", "VB-NUM-06": "decimal numbers that are almost equal count as equal here",
             "VB-NUM-07": "\\ cuts instead of rounding first", "VB-NUM-13": "-2 ^ 2 is 4 here", "VB-NUM-09": "text that is no number becomes 0 in a hidden conversion", "VB-VAL-19": "text that is no number becomes 0 in a hidden conversion", "VB-NUM-16": "halves are always rounded up here", "VB-NUM-18": "the end of a loop with Byte is another one here", "VB-VAL-06": "a stored Null gives error 13 instead of 94", "VB-VAL-07": "a comparison with Null gives error 13",
             "VB-VAL-12": "text and numbers are compared in another way here", "VB-TXT-05": "the character set of Windows is not here", "VB-TXT-06": "a String with a fixed length keeps longer text here"}
DIFFERENT = {"office": DIFFERENT, "script": {"VB-NUM-13": "-2 ^ 2 is 4 here", "VB-TIM-07": "steps of a month are calculated in another way here", "VB-COL-07": "Split of an empty text gives one part here"} if os.name != "nt" else {}}
EXPLICIT = re.compile(r"(?i)\bC(Int|Lng|Dbl|Sng|Date|Cur|Dec|Byte|Bool)\s*\(")     # a conversion that is written down gives the same error in every engine
ROUNDED = {"cint": "ProofCInt", "clng": "ProofCLng", "cbyte": "ProofCByte", "val": "ProofVal"}


class Needs(ValueError):
    """The proof has to say what this part does."""


# ---------- which programs this computer has ----------
def office():
    """The program file of LibreOffice, or None."""
    names = ["/usr/lib/libreoffice/program/soffice.bin", "/opt/libreoffice*/program/soffice.bin", "/usr/lib64/libreoffice/program/soffice.bin", "/Applications/LibreOffice.app/Contents/MacOS/soffice"]
    if os.name == "nt":
        names = [os.path.join(os.environ.get(k, r"C:\Program Files"), "LibreOffice", "program", "soffice.com") for k in ("ProgramFiles", "ProgramFiles(x86)")]
    return next((p for n in names for p in sorted(glob.glob(n), reverse=True)), None)


def script_host():
    """How to start the script host: on Windows the real one, elsewhere the one of Wine. A list, or None."""
    if os.name == "nt":
        p = os.path.join(os.environ.get("SYSTEMROOT", r"C:\Windows"), "System32", "cscript.exe")
        return [p] if os.path.exists(p) else None
    wine = next((p for p in ("/usr/lib/wine/wine64", shutil.which("wine64"), shutil.which("wine")) if p and os.path.exists(p)), None)
    return [wine, "cscript.exe"] if wine else None


@functools.lru_cache(None)
def version(what):
    try:
        if what == "office":
            p = office()
            return re.search(r"[\d.]+", subprocess.run([p, "--version"], capture_output=True, text=True, timeout=60, env=dict(os.environ, HOME=tempfile.gettempdir())).stdout or "?")[0] if p else None
        if not script_host():
            return None
        if os.name == "nt":
            return "Windows Script Host"
        return "Wine " + re.search(r"[\d.]+", subprocess.run([script_host()[0], "--version"], capture_output=True, text=True, timeout=60, env=clean_wine("/nonexistent")).stdout or "?")[0]
    except (OSError, subprocess.TimeoutExpired, TypeError):
        return None


def clean_wine(prefix, **more):
    return {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": tempfile.gettempdir(), "WINEPREFIX": prefix, "WINEDEBUG": "-all", "WINEDLLOVERRIDES": "mscoree,mshtml=", "LC_ALL": "C.UTF-8", **more}


@functools.lru_cache(None)
def wine_home():
    """An empty Windows folder for the script host, made once for each run of the tool."""
    folder = tempfile.mkdtemp(prefix="proofwine")

    def away():
        subprocess.run([shutil.which("wineserver") or "wineserver", "-k"], capture_output=True, env=clean_wine(folder))
        shutil.rmtree(folder, True)
    atexit.register(away)
    subprocess.run([script_host()[0], "wineboot", "-i"], capture_output=True, timeout=300, env=clean_wine(folder))
    return folder


# ---------- the copy of the code ----------
@functools.lru_cache(8)
def units(root):
    return vbfiles.read(root)[1].units


def unit_of(root, file, line=0):
    """The part of a file that holds the line (a page can have several parts)."""
    here = [u for u in units(root) if u.path == file]
    return next((u for u in here for p in u.procs if p.line <= line <= p.end), here[0] if here else None)


def name_of(unit):
    return unit.attrs.get("vb_name") or re.sub(r"\W", "_", os.path.splitext(unit.path.rsplit("/", 1)[-1])[0])


def words(text):
    return {w.lower() for w in re.findall(r"[^\W\d]\w*", text)}


def stands(texts):
    """What the proof answers for: every name after Stand_, in small letters -> as written."""
    return {m[1].lower(): m[1] for t in texts for m in re.finditer(r"(?im)\bStand_(\w+)", t)}


def is_class(unit):
    return unit.path.lower().endswith(".cls") and unit.top.kind != "document"


def tokens(unit):
    """The tokens with their places in the code of the unit; the lines of a page differ from its code."""
    x = copy.copy(unit)
    x.lines = unit.source.split("\n")
    return vbmodel.lex(x)


class Edits:
    """Changes to single places of the lines, applied from the right."""
    def __init__(self):
        self.of = {}

    def put(self, line, a, b, text):
        self.of.setdefault(line, []).append((a, b, text))

    def apply(self, line, s):
        for a, b, text in sorted(self.of.get(line, ()), key=lambda x: (x[0], x[1]), reverse=True):
            s = s[:a] + text + s[b:]
        return s


def code_of(unit):
    """The lines that are read as code. The text of a page has its own lines, with the page around them left out."""
    lines = unit.source.split("\n")
    out = [s if n in unit.read_lines else "" for n, s in enumerate(lines, 1)]
    if unit.dialect != "vbs":
        out = ["" if re.match(r"(?i)\s*(attribute\s+\w|#\s*(if|else|elseif|end|const)\b)", s) else s for s in out]
    return out


def wanted(all_units, first, proof, also):
    """The procedures the test needs: named in the proof, or called from one of them. {unit: set of procedures}."""
    names = words(proof) | also
    pool = [(u, p) for u in all_units for p in u.procs if p.kind != "script"]
    take, todo = {}, [(u, p) for u, p in pool if u is first and p.low in names]
    for u in all_units:
        if u is not first and is_class(u) and name_of(u).lower() in names:
            todo += [(u, p) for p in u.procs]
    while todo:
        u, p = todo.pop()
        if p in take.setdefault(id(u), (u, set()))[1]:
            continue
        take[id(u)][1].add(p)
        text = words("\n".join(u.source.split("\n")[p.line - 1:p.end]))
        for v, q in pool:
            if q.low in text and (v is u or q.public or True) and q not in take.get(id(v), (v, ()))[1] and (v is u or not any(x is u and y.low == q.low for x, y in pool)):
                todo.append((v, q))
            elif is_class(v) and name_of(v).lower() in text and q not in take.get(id(v), (v, ()))[1]:
                todo.append((v, q))
    take.setdefault(id(first), (first, set()))
    for _ in range(len(all_units)):             # modules that only give a variable, a constant or a type
        text = names | set().union(*(words("\n".join(s for n, s in enumerate(u.source.split("\n"), 1) if any(p.line <= n <= p.end for p in ps) or not any(p.line <= n <= p.end for p in u.procs))) for u, ps in take.values()))
        more = [u for u in all_units if id(u) not in take and not is_class(u) and ({x.low for x in u.top.fields} | {t.low for t in u.types if t is not u.top}) & text]
        if not more:
            break
        take.update({id(u): (u, set()) for u in more})
    return take


def spots(unit):
    """{line: column} where a mark goes: before the first statement of the line, after a line number or label."""
    out = {}
    lines = unit.source.split("\n")
    for n in unit.starts:
        s = lines[n - 1]
        if re.match(r"(?i)\s*(mybase|myclass|me)\s*\.\s*new\b", s) and unit.net:
            continue
        m = re.match(r"\s*(\d+\s*:?\s*|(?!(?i:else|default)\b)[^\W\d]\w*:(?!=)\s*)?", s)
        out[n] = m.end()
    return out


def arguments(toks, i):
    """Ranges of the arguments after the name at i, and whether brackets stand around them: ([(first, last)], bracket index or None, end)."""
    first = toks[i - 1].kind == "nl" or toks[i - 1].low in ("then", "else", "call")
    k, depth, got, start = i + 1, 0, [], i + 1
    inside = toks[k].text == "(" and (not first or toks[i - 1].low == "call")
    if inside:
        k += 1
        start = k
    while True:
        t = toks[k]
        if t.kind in ("nl", "eof") or not inside and depth == 0 and t.low == "else":
            break
        if t.text in "([" and t.kind == "op":
            depth += 1
        elif t.text in ")]" and t.kind == "op":
            if depth == 0:
                break
            depth -= 1
        elif t.text == "," and depth == 0:
            got.append((start, k))
            start = k + 1
        k += 1
    got.append((start, k))
    return got, k


def rewrite(unit, keep, stand, edits, known, asks, real=False):
    """Give the names of the outside world to the stand-ins."""
    toks, script = tokens(unit), unit.dialect == "vbs"
    own = {p.low for p in unit.procs}
    calls = {d.low: d for t in unit.types for d in t.declares}
    inside = lambda n: any(p.line <= n <= p.end for p in keep) or not any(p.line <= n <= p.end for p in unit.procs if p.kind != "script")
    for i, t in enumerate(toks):
        if t.kind != "id" or t.value == "quoted" or not inside(t.line):
            continue
        before = toks[i - 1] if i else None
        nxt = toks[i + 1]
        dot = before is not None and before.text == "."
        me = dot and i > 1 and toks[i - 2].low == "me"
        if dot and not me:
            if script and t.low in PADDOT:
                pad(edits, toks, i, PADDOT[t.low])
            continue
        if before is not None and (before.low in ("as", "new")) and not script:
            j, name = i, t.text
            if t.low == "new":
                continue
            while toks[j + 1].text == "." and toks[j + 2].kind == "id":
                j += 2
                name += "_" + toks[j].text
            low = name.lower()
            new = before.low == "new"
            if low in stand:
                edits.put(t.line, t.pos, toks[j].end, "Stand_" + stand[low])
            elif low in ("longptr", "longlong"):
                edits.put(t.line, t.pos, t.end, "Long")
            elif low.split("_")[-1] in BASIC and "_" in low:
                edits.put(t.line, t.pos, toks[j].end, name.split("_")[-1])
            elif low not in BASIC and low not in known:
                if new:
                    asks.append(f"a class module Stand_{name} for New {name.replace('_', '.')} in line {t.line}")
                edits.put(t.line, t.pos, toks[j].end, "Object")
            continue
        if t.low == "me" and nxt.text == "." and not is_class(unit) and toks[i + 2].low in stand:
            edits.put(t.line, t.pos, nxt.end, "")
            continue
        if t.low in stand and not (before is not None and before.low in ("sub", "function", "get", "let")):
            edits.put(t.line, t.pos, t.end, "Stand_" + stand[t.low])
            continue
        if me:
            continue
        if t.low == "vba" and nxt.text == ".":
            edits.put(t.line, t.pos, nxt.end, "")
        elif t.low == "debug" and nxt.text == "." and toks[i + 2].low == "print" and not script:
            edits.put(t.line, t.pos, toks[i + 2].end, "ProofPrint")
            k = i + 3
            while toks[k].kind not in ("nl", "eof"):
                if toks[k].text == ";":
                    edits.put(toks[k].line, toks[k].pos, toks[k].end, "," if toks[k + 1].kind not in ("nl", "eof") else "")
                k += 1
        elif script and unit.page == "asp" and t.low in PAGE:
            edits.put(t.line, t.pos, t.end, PAGE[t.low])
            if t.low == "response" and nxt.text == "." and toks[i + 2].low == "end":
                edits.put(t.line, toks[i + 2].pos, toks[i + 2].end, "Finish")
        elif script and t.low == "wscript" and nxt.text == "." and toks[i + 2].low in ("createobject", "getobject"):
            edits.put(t.line, t.pos, toks[i + 2].end, "ProofMake")
        elif script and t.low in ("createobject", "getobject") and t.low not in own:
            edits.put(t.line, t.pos, t.end, "ProofMake")
        elif t.low in ANSWERS and t.low not in own:
            if script and t.low == "shell" or nxt.text == "=" and before.kind == "nl":
                continue
            edits.put(t.line, t.pos, t.end, ANSWERS[t.low])
            if script and t.low in PAD:
                pad(edits, toks, i, PAD[t.low])
        elif not script and not real and t.low in ROUNDED and nxt.text == "(" and t.low not in own:
            edits.put(t.line, t.pos, t.end, ROUNDED[t.low])
        elif t.low in calls and not (before.low in ("sub", "function")):
            if t.low == "sleep":
                edits.put(t.line, t.pos, t.end, "ProofPrint")
            else:
                asks.append(f"Stand_{t.text} for the Windows call in line {t.line}")
        elif t.low in OUTSIDE and t.low not in own:
            asks.append(f"Stand_{t.text} for line {t.line}")


def pad(edits, toks, i, count):
    """VBScript has no optional parameters, so the missing ones are filled in."""
    got, k = arguments(toks, i)
    if len(got) == 1 and got[0][0] == got[0][1]:
        got = []
        edits.put(toks[k].line, toks[k].pos, toks[k].pos, " " + ", ".join(['""'] * count))
        return
    for a, b in got[:-1]:
        if a == b:
            edits.put(toks[b].line, toks[b].pos, toks[b].pos, '""')
    if len(got) < count:
        edits.put(toks[k - 1].line, toks[k - 1].end, toks[k - 1].end, ', ""' * (count - len(got)))


def office_copy(unit, keep, stand, known, asks, marked, real=False):
    """One module for LibreOffice: the declarations and the procedures the test needs."""
    edits, lines = Edits(), code_of(unit)
    plain_calls(tokens(unit), edits)
    rewrite(unit, keep, stand, edits, known, asks, real)
    inside = {n for p in keep for n in range(p.line, p.end + 1)}
    if marked:
        for n, col in spots(unit).items():
            if n in inside:
                edits.put(n, col, col, f"ProofMark {n}: ")
    out = [edits.apply(n, s) for n, s in enumerate(lines, 1)]
    for p in unit.procs:
        if p not in keep:
            for n in range(p.line, p.end + 1):
                out[n - 1] = ""
    for t in unit.types:
        for d in t.declares:
            n = d.line
            while re.search(r"\s_\s*$", lines[n - 1]) and n < len(lines):
                out[n - 1] = ""
                n += 1
            out[n - 1] = ""
    options = []
    for n, s in enumerate(out):
        m = re.match(r"(?i)\s*option\s+(\w+)(\s+\w+)?", s)
        if m:
            options += [m[0].strip()] if m[1].lower() in ("explicit", "base", "compare") else []
            out[n] = ""
        out[n] = re.sub(r"(?i)^(\s*)global\s+", r"\1Public ", out[n])
    for p in keep if marked and not is_class(unit) else ():                    # the proof calls them from its own module
        out[p.line - 1] = re.sub(r"(?i)^(\s*)(private|friend)\s+(?=(static\s+)?(sub|function|property)\b)", r"\1Public ", out[p.line - 1])
    if not marked and "option explicit" not in [o.lower() for o in options]:
        options = [o for o in options if o.lower() != "option explicit"]
    return "\n".join(["Option VBASupport 1"] + (["Option ClassModule"] if is_class(unit) else []) + options + out)


def xba(name, text):
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE script:module PUBLIC "-//OpenOffice.org//DTD OfficeDocument 1.0//EN" "module.dtd">
<script:module xmlns:script="http://openoffice.org/2000/script" script:name="{name}" script:language="StarBasic">{escape(text)}</script:module>
"""


def library(names):
    return """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE library:library PUBLIC "-//OpenOffice.org//DTD OfficeDocument 1.0//EN" "library.dtd">
<library:library xmlns:library="http://openoffice.org/2000/library" library:name="Standard" library:readonly="false" library:passwordprotected="false">
""" + "".join(f' <library:element library:name="{n}"/>\n' for n in names) + "</library:library>\n"


WORDS = {"else", "end", "loop", "next", "wend", "stop", "return", "do", "doevents", "beep", "close", "reset", "resume", "randomize", "exit"}


def plain_calls(toks, edits):
    """In LibreOffice a name with nothing but a colon after it is a label, also in the middle of a line. Call keeps it a call."""
    numbers = set()
    for i, t in enumerate(toks[:-1]):
        if t.kind == "num" and (i == 0 or toks[i - 1].kind == "nl" and toks[i - 1].text == "\n") and t.text.isdigit():        # several line numbers in one procedure stop LibreOffice
            numbers.add(t.text)
            edits.put(t.line, t.pos, toks[i + 1].end if toks[i + 1].text == ":" else t.end, f"L{t.text}: ")
    for i, t in enumerate(toks[1:-1], 1):
        if t.kind == "num" and t.text in numbers and toks[i - 1].low in ("goto", "gosub", "resume", "then", "else"):
            edits.put(t.line, t.pos, t.end, ("GoTo L" if toks[i - 1].low in ("then", "else") else "L") + t.text)
        if t.kind == "id" and toks[i - 1].kind == "nl" and toks[i - 1].text == ":" and toks[i + 1].text == ":" and toks[i + 1].kind == "nl" and t.low not in WORDS:
            edits.put(t.line, t.pos, t.pos, "Call ")


def strip_head(text, dialect="vba", marked=False):
    """A module or class file without its header and attributes. Marked: its own statements say 0, so a fault of the test is not taken for one of the code."""
    u = vbmodel.parse("x.cls", text, dialect)
    lines, edits = code_of(u), Edits()
    if dialect == "vba":
        plain_calls(tokens(u), edits)
        lines = [edits.apply(n, s) for n, s in enumerate(lines, 1)]
    if marked:
        steps = [p for p in u.procs if p.kind != "script" and not p.low.startswith("stand_")]
        for n, col in spots(u).items():
            if any(p.line < n <= p.end for p in steps):
                lines[n - 1] = lines[n - 1][:col] + "ProofMark 0: " + lines[n - 1][col:]
    return "\n".join(lines)


def office_modules(root, file, line, proof, stubs, sources=None, real=False):
    """{module name: text} of a VBA or Visual Basic 6 proof, ready for LibreOffice."""
    first = unit_of(root, file, line)
    if first is None:
        raise Needs(f"{file} holds no Visual Basic that can be read")
    folder = getattr(first, "book", None)
    near = [u for u in units(root) if not u.net and u.dialect != "vbs" and (u is first or (sources is not None and u.path in sources) or sources is None and getattr(u, "book", None) == folder and (folder or os.path.dirname(u.path) == os.path.dirname(first.path)))]
    texts = {name: text for name, text in stubs}
    stand = stands([proof, *texts.values(), *["Stand_" + n[6:] for n in texts if n.startswith("Stand_")]])
    take = wanted(near, first, proof + "\n".join(texts.values()), {p.low for p in first.procs if p.line <= line <= p.end})
    known = {t.low for u, _ in take.values() for t in u.types if t is not u.top} | {name_of(u).lower() for u, _ in take.values() if is_class(u)}
    asks, out = [], {}
    for u, keep in take.values():
        out[name_of(u)] = office_copy(u, keep, stand, known, asks, u is first, real)
    if asks:
        raise Needs("the proof needs " + "; ".join(dict.fromkeys(asks)))
    with open(os.path.join(HERE, "runner", "ProofOffice.bas"), encoding="utf-8") as fh:
        out["ProofOffice"] = "Option VBASupport 1\nOption Explicit\n" + fh.read()
    steps = "".join(f'        Case "{n}": ProofStep = {n}()\n' for n in ("NormalUse", "Control", "Attack"))
    out["ProofSteps"] = "Option VBASupport 1\n" + "\n".join(re.sub(r"(?i)^\s*option\s+(explicit|vbasupport).*", "", s) for s in strip_head(proof, marked=True).split("\n")) + f"\n\nPublic Function ProofStep(ByVal stepName As String) As Variant\n    Select Case stepName\n{steps}    End Select\nEnd Function\n"
    for name, text in texts.items():
        out[name] = "Option VBASupport 1\n" + ("Option ClassModule\n" if name.startswith("Stand_") else "") + strip_head(text)
    return out


def for_import(root, file, line, proof, stubs, sources=None):
    """{file name: text} of the same proof for the editor of Office or Visual Basic 6. There the language of Microsoft rounds and calculates itself."""
    out = {}
    for name, text in office_modules(root, file, line, proof, stubs, sources, real=True).items():
        kind = bool(re.search(r"(?im)^option classmodule$", text))
        text = re.sub(r"(?im)^option (vbasupport 1|classmodule)\n", "", text)
        head = 'VERSION 1.0 CLASS\nBEGIN\n  MultiUse = -1  \'True\nEND\n' if kind else ""
        out[name + (".cls" if kind else ".bas")] = head + f'Attribute VB_Name = "{name}"\n' + text
    out["ProofGo.bas"] = 'Attribute VB_Name = "ProofGo"\nOption Explicit\n' + "".join(f'\nPublic Sub Proof{n}()\n    If Dir$(Environ$("TEMP") & "\\proof-{n}.txt") <> "" Then Kill Environ$("TEMP") & "\\proof-{n}.txt"\n    ProofRun Environ$("TEMP") & "\\proof-{n}.txt", Environ$("TEMP"), "{n}"\n    MsgBox "{n}: done"\nEnd Sub\n' for n in ("NormalUse", "Control", "Attack"))
    return out


# ---------- VBScript ----------
def script_text(root, file, line, proof, stubs):
    """The text of a VBScript proof. What stands outside of procedures becomes Script_Main, so the proof can prepare things first."""
    first = unit_of(root, file, line)
    if first is None:
        raise Needs(f"{file} holds no VBScript that can be read")
    stand = stands([proof, *[t for _, t in stubs]])
    edits, asks = Edits(), []
    procs = [p for p in first.procs if p.kind != "script"]
    rewrite(first, procs, stand, edits, set(), asks)
    lines = code_of(first)
    for n, col in spots(first).items():
        if not re.match(r"(?i)\s*(dim|const|public|private|option|redim\s+preserve\b(?=x))\b", lines[n - 1]):
            edits.put(n, col, col, f"ProofMark {n} : ")
    new = [edits.apply(n, s) for n, s in enumerate(lines, 1)]
    held = {n for p in procs for n in range(p.line, p.end + 1)} | {n for t in first.types if t is not first.top for n in range(t.line, t.end + 1)}
    parts, body = [], []
    for n, s in enumerate(new, 1):
        decl = re.match(r"(?i)\s*(dim|const|public|private)\b[^:'\"]*(?=:|'|$)", s) if n not in held else None
        if n in held:
            parts.append(s)
            body.append("")
        elif decl:
            parts.append(decl[0])
            body.append(re.sub(r"^\s*:", "", s[decl.end():]))
        else:
            parts.append("")
            body.append("" if re.match(r"(?i)\s*option\s+explicit", s) else s)
    said = {t.text.lower(): t.text for i, t in enumerate(tokens(first)) if t.kind == "id"}
    known = {x.low for x in first.top.fields} | {p.low for p in procs} | {v.low for p in first.procs if p.kind == "script" for n in p.body.walk() if n.k in ("Dim", "ReDim") for v in getattr(n, "vars", ())}
    free = [] if "explicit" in first.options else sorted({n.left.low for p in first.procs if p.kind == "script" for n in p.body.walk() if n.k == "Assign" and n.left.k == "Name"} | {n.var.low for p in first.procs if p.kind == "script" for n in p.body.walk() if n.k in ("For", "ForEach") and n.var.k == "Name"})
    free = [said[n] for n in free if n not in known and n in said]
    with open(os.path.join(HERE, "runner", "ProofScript.vbs"), encoding="utf-8") as fh:
        kit = fh.read()
    explicit = "Option Explicit\n" if "explicit" in first.options else ""
    maker = "Stand_CreateObject" if "createobject" in stand else "ProofCreateObject"
    text = explicit + "\n".join(parts) + "\n" + "".join(f"Dim {n}\n" for n in free) + kit + f"""
Function ProofMake(name)
    Set ProofMake = {maker}(name)
End Function
Sub Script_Main()
""" + "\n".join(body) + """
End Sub
""" + "\n".join(re.sub(r"(?i)^\s*option\s+explicit.*", "", t) for _, t in stubs) + "\n" + re.sub(r"(?im)^\s*option\s+explicit.*", "", strip_head(proof, "vbs", True)) + """
Dim ProofResult
ProofLog = WScript.Arguments(0)
ProofLine = 0
ProofWrite "PROOF: started"
On Error Resume Next
Select Case WScript.Arguments(1)
    Case "NormalUse"
        ProofResult = NormalUse()
    Case "Control"
        ProofResult = Control()
    Case "Attack"
        ProofResult = Attack()
End Select
If Err.Number <> 0 Then
    ProofLog = WScript.Arguments(0)
    ProofWrite "PROOF: ended by error " & Err.Number & " " & Err.Description
    ProofWrite "PROOF-LAST " & ProofLine
ElseIf ProofResult Then
    ProofWrite "PROOF: returned true"
Else
    ProofWrite "PROOF: returned false"
End If
"""
    return text


def stub_files(kit, names):
    """[(name, text)] of the stand-in files beside a proof."""
    out = []
    for x in names:
        p = os.path.join(kit, x)
        for q in sorted(glob.glob(os.path.join(p, "*"))) if os.path.isdir(p) else [p]:
            with open(q, "rb") as fh:
                out.append((os.path.splitext(os.path.basename(q))[0], vbfiles.text_of(fh.read())))
    return out


# ---------- one step ----------
@functools.lru_cache(None)
def empty_profile():
    """A user folder that LibreOffice made itself, once for each run of the tool. The settings of the person are never used."""
    folder = tempfile.mkdtemp(prefix="proofoffice")
    atexit.register(shutil.rmtree, folder, True)
    subprocess.run([office(), "--headless", "--norestore", "--terminate_after_init", "-env:UserInstallation=" + address(os.path.join(folder, "p"))], capture_output=True, timeout=120, env=dict(PATH=os.environ.get("PATH", ""), HOME=folder, LC_ALL="C.UTF-8", **{k: v for k, v in os.environ.items() if k.upper() in ("SYSTEMROOT", "TEMP", "TMP", "WINDIR")}))
    return os.path.join(folder, "p")


def address(path):
    return "file:///" + path.replace(os.sep, "/").lstrip("/")


def office_profile(folder, modules):
    """A user folder for LibreOffice with nothing in it but the modules of the proof."""
    shutil.copytree(empty_profile(), folder)
    base = os.path.join(folder, "user", "basic", "Standard")
    for n in os.listdir(base):
        os.remove(os.path.join(base, n))
    for name, text in modules.items():
        with open(os.path.join(base, name + ".xba"), "w", encoding="utf-8") as fh:
            fh.write(xba(name, text))
    with open(os.path.join(base, "script.xlb"), "w", encoding="utf-8") as fh:
        fh.write(library([*modules, "ProofGo"]))


def quoted(text):
    return '"' + str(text).replace('"', '""') + '"'


def command(made, step, log, work, profile):
    """The program and its environment for one step."""
    if made["engine"] == "office":
        shutil.copytree(made["profile"], profile)
        with open(os.path.join(profile, "user", "basic", "Standard", "ProofGo.xba"), "w", encoding="utf-8") as fh:
            fh.write(xba("ProofGo", f"Option VBASupport 1\nPublic Sub Main()\n    ProofRun {quoted(log)}, {quoted(work)}, {quoted(step)}\nEnd Sub\n"))
        return [office(), "--headless", "--norestore", "--nologo", "-env:UserInstallation=" + address(profile), "macro:///Standard.ProofGo.Main"], None
    path = (lambda p: p) if os.name == "nt" else (lambda p: "Z:" + p.replace("/", "\\"))
    args = [*script_host(), "//nologo", path(made["script"]), path(log), step]
    return args, None if os.name == "nt" else clean_wine(wine_home())


def windows_text(text):
    return text.replace("\n", "\r\n").encode("cp1252", "replace")


if __name__ == "__main__":
    print("LibreOffice:", version("office"), " script host:", version("script"))
    sys.exit(0)
