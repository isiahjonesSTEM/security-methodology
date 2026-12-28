"""Results of other tools: SARIF files of compilers and analyzers, and logs of sanitizers and Valgrind from your own tests.
They are read as data. Each one is a candidate like any other and still needs its own test."""
import json
import os
import re

from legacy import note

SKIP_RULES = re.compile(r"^(modernize|readability|google-readability|llvm|fuchsia|altera|hicpp-(use|named|braces)|style)")
SANITIZER = re.compile(r"(?:ERROR|WARNING): (AddressSanitizer|ThreadSanitizer|MemorySanitizer|LeakSanitizer|HWAddressSanitizer): ([^\n(]+)")
UBSAN = re.compile(r"^(?P<file>[^\s:][^:\n]*):(?P<line>\d+):(?P<col>\d+): runtime error: (?P<what>[^\n]+)", re.M)
FRAME = re.compile(r"#\d+\s+(?:0x[0-9a-f]+\s+)?(?:in\s+)?(?P<func>[^\n]*?)\s+(?P<file>[^\s:()]+\.\w+):(?P<line>\d+)")
VALGRIND = re.compile(r"^==\d+== (Invalid (?:read|write) of size \d+|Conditional jump[^\n]*|Use of uninitialised[^\n]*|Mismatched free\(\)[^\n]*|Invalid free\(\)[^\n]*|[\d,]+ (?:\([^)]*\) )?bytes in [\d,]+ blocks are definitely lost[^\n]*|Possible data race[^\n]*|Syscall param[^\n]*)", re.M)
VFRAME = re.compile(r"(?:at|by) 0x[0-9A-F]+: ([^\n]*?) \(([^\s:()]+):(\d+)\)")
CWES = (("heap-use-after-free", "CWE-416"), ("stack-use-after", "CWE-562"), ("heap-buffer-overflow", "CWE-122"), ("stack-buffer-overflow", "CWE-121"), ("global-buffer-overflow", "CWE-787"), ("double-free", "CWE-415"), ("alloc-dealloc-mismatch", "CWE-762"), ("container-overflow", "CWE-787"), ("data race", "CWE-362"), ("uninit", "CWE-457"),
        ("lost", "CWE-401"), ("leak", "CWE-401"), ("null pointer", "CWE-476"), ("overflow", "CWE-190"), ("out of bounds", "CWE-129"), ("shift", "CWE-1335"), ("misaligned", "CWE-188"), ("downcast", "CWE-843"), ("vptr", "CWE-843"), ("division by zero", "CWE-369"), ("invalid read", "CWE-125"), ("invalid write", "CWE-787"), ("mismatched free", "CWE-762"), ("invalid free", "CWE-590"), ("new-delete-type", "CWE-762"), ("odr", "CWE-758"))


def place(base, name):
    """The path inside the project, or None when the file belongs to somebody else."""
    name = re.sub(r"^file://(localhost)?", "", name).replace("%20", " ")
    full = name if os.path.isabs(name) else os.path.join(base, name)
    if os.path.exists(full):
        rel = os.path.relpath(full, base).replace(os.sep, "/")
        return None if rel.startswith("..") else rel
    parts = name.replace("\\", "/").split("/")
    for k in range(len(parts)):
        rel = "/".join(parts[k:])
        if rel and os.path.exists(os.path.join(base, rel)):
            return rel
    return None


def item(base, rule, rel, line, why, cwe=None):
    code = ""
    try:
        with open(os.path.join(base, rel), encoding="utf-8", errors="replace") as fh:
            rows = fh.read().split("\n")
        code = rows[line - 1] if 0 < line <= len(rows) else ""
    except OSError:
        pass
    out = note(rule, rel, line, code, why)
    if cwe:
        out["cwe"] = cwe
    return out


def cwe_of(words):
    low = words.lower()
    return next((c for w, c in CWES if w in low), None)


def sarif(base, path):
    with open(path, encoding="utf-8-sig") as fh:
        doc = json.load(fh)
    out = []
    for run in doc.get("runs", []):
        driver = run.get("tool", {}).get("driver", {})
        tags = {x.get("id"): " ".join(map(str, (x.get("properties") or {}).get("tags", []))) + json.dumps(x.get("relationships", ""))[:2000] for x in driver.get("rules", [])}
        for x in run.get("results", []):
            rule = x.get("ruleId", "")
            if SKIP_RULES.search(rule) or x.get("suppressions") or x.get("kind") in ("pass", "notApplicable"):
                continue
            spot = (x.get("locations") or [{}])[0].get("physicalLocation", {})
            rel = place(base, spot.get("artifactLocation", {}).get("uri", ""))
            if rel is None:
                continue
            m = re.search(r"(?i)cwe-?(\d+)", tags.get(rule, "") + rule)
            out.append(item(base, "CPP-ANA-01", rel, spot.get("region", {}).get("startLine", 0), f"{driver.get('name', 'analyzer')} {rule}: {x.get('message', {}).get('text', '')[:160]}", f"CWE-{int(m[1])}" if m else None))
    return out


def log(base, path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        body = fh.read()
    out = []

    def add(what, part, frame):
        for m in frame.finditer(part):
            name, line = (m["file"], m["line"]) if "file" in m.groupdict() else (m[2], m[3])
            rel = place(base, name)
            if rel and not re.search(r"(^|/)(gtest|gmock|catch2?|sanitizer|asan|tests?)/", rel):
                out.append(item(base, "CPP-ANA-02", rel, int(line), what.strip()[:200], cwe_of(what)))
                return
    marks = list(SANITIZER.finditer(body))
    for k, m in enumerate(marks):
        add(f"{m[1]}: {m[2]}", body[m.end():marks[k + 1].start() if k + 1 < len(marks) else len(body)], FRAME)
    for m in UBSAN.finditer(body):
        rel = place(base, m["file"])
        if rel:
            out.append(item(base, "CPP-ANA-02", rel, int(m["line"]), f"UndefinedBehaviorSanitizer: {m['what'][:180]}", cwe_of(m["what"])))
    marks = list(VALGRIND.finditer(body))
    for k, m in enumerate(marks):
        add(f"Valgrind: {m[1]}", body[m.end():marks[k + 1].start() if k + 1 < len(marks) else len(body)], VFRAME)
    return out


def read(base, sarif_files=(), logs=()):
    out, seen = [], set()
    for x in [f for p in sarif_files for f in sarif(base, p)] + [f for p in logs for f in log(base, p)]:
        key = (x["rule"], x["file"], x["line"], x["note"])
        if key not in seen:
            seen.add(key)
            out.append(x)
    return out
