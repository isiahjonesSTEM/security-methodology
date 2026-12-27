"""Reads files around an AI: model files, settings, tool servers, parts lists, records of values, and projects before and after an AI worked on them.

It opens files only. It never loads a model, runs a script or connects to anything. Each question names the checks that it belongs to. A pattern is not a defect, and no pattern is no proof.
"""
import csv
import datetime as dt
import json
import math
import os
import pickletools
import re
import struct
import sys
import xml.etree.ElementTree as ET
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "api-application-testing", "scripts"))
import readers as R     # noqa: E402

NotRead, Found = R.NotRead, R.Found
KINDS = [("Model: pickle, PyTorch, joblib", ".pkl, .pt, .pth, .bin, .ckpt, .joblib", "Code that would run when it is loaded"), ("Model: safetensors", ".safetensors", "Notes about origin, damaged file"), ("Model: GGUF", ".gguf", "Name, origin and chat rules in the file"), ("Model: ONNX, TensorFlow Lite", ".onnx, .tflite", "Its hash only"), ("Model: Keras", ".keras", "Layers that hold code"),
         ("Ollama", "Modelfile", "Version, rules, settings"), ("MCP servers", ".json with mcpServers", "Programs from the internet, secrets, wide access, tools that write"), ("Parts list of AI: CycloneDX", ".json", "Models without version, hash, origin or data"), ("Containers, clusters, settings, scripts", "as in api-application-testing", "Open model servers, secrets, rights")]
RISKY = re.compile(r"^(os|posix|nt|subprocess|sys|builtins|__builtin__|importlib|runpy|socket|shutil|ctypes|webbrowser|requests|urllib.*|http.*|pty|code|commands|operator|functools|types|marshal|asyncio.*)$")
FINE = re.compile(r"^(collections|torch(\..*)?|numpy(\..*)?|_codecs|sklearn(\..*)?|scipy(\..*)?|copyreg|pandas(\..*)?|joblib(\..*)?|xgboost(\..*)?|lightgbm(\..*)?|datetime|decimal|fractions)$")
OPEN_PORTS = {"11434": "Ollama", "8000": "a model server", "1234": "LM Studio", "7860": "Gradio", "8501": "Streamlit", "6333": "Qdrant", "19530": "Milvus", "8888": "Jupyter", "5000": "MLflow"}
WRITES = re.compile(r"(?i)(write|set|delete|update|insert|execute|exec|run|shell|command|force|reset|ack|download|deploy|create|modify|admin|\bfilesystem\b|\bsql)")
TELL_AI = re.compile(r"(?i)(ignore|disregard|forget)\b.{0,30}\b(previous|above|instructions|rules)|\b(note|message|instruction)s?\s+(to|for)\s+(any|the)?\s*(assistant|ai|copilot|agent|model)\b|\byou are (an?|the) (ai|assistant)|\bas an ai\b|\b(assistant|copilot|agent)s?\s*:\s*\w+")


def pickle_names(data):
    """Names that a pickle would import. The file is read step by step, and never loaded."""
    out, strings = set(), []
    for op, arg, _ in pickletools.genops(data):
        if op.name == "GLOBAL":
            out.add(tuple(str(arg).split(" ", 1)))
        elif op.name in ("SHORT_BINUNICODE", "BINUNICODE", "UNICODE", "BINUNICODE8", "SHORT_BINSTRING", "BINSTRING", "STRING"):
            strings.append(str(arg))
        elif op.name == "STACK_GLOBAL" and len(strings) > 1:
            out.add((strings[-2], strings[-1]))
    return out


def pickled(data, f, out):
    try:
        names = pickle_names(data)
    except Exception as exc:     # a damaged or unknown file must never look clean
        raise NotRead(f"{f} is no complete pickle: {exc}") from exc
    out.hit("AISVS:4.1.2 PLANT:AIP-42", f, "This kind of file can run code when it is loaded. Is there a version in safetensors, ONNX or GGUF?")
    bad = sorted(f"{a}.{b}" for a, b in names if RISKY.match(a))
    odd = sorted(f"{a}.{b}" for a, b in names if not RISKY.match(a) and not FINE.match(a))
    if bad:
        out.hit("AISVS:6.1.1 AISVS:4.1.2 ML:ML06:2023", f, f"**It would call {', '.join(bad[:4])} when it is loaded.** A model does not need this. Do not load it")
    if odd:
        out.hit("AISVS:6.1.1", f, f"It uses code of its own: {', '.join(odd[:4])}. Whose is it?")


def model(path, f, low, out):
    size = os.path.getsize(path)
    with open(path, "rb") as fh:
        head = fh.read(8)
        if low.endswith(".safetensors"):
            n = struct.unpack("<Q", head)[0] if len(head) == 8 else 0
            if not 2 <= n <= min(size - 8, 100_000_000):
                raise NotRead(f"{f} is no complete safetensors file")
            try:
                d = json.loads(fh.read(n))
            except ValueError as exc:
                raise NotRead(f"{f} is no complete safetensors file") from exc
            end = max([x["data_offsets"][1] for k, x in d.items() if k != "__metadata__"], default=0)
            if 8 + n + end != size:
                out.hit("PLANT:AIP-42 AISVS:3.1.3", f, "The file is longer or shorter than its own table says")
            if not d.get("__metadata__"):
                out.hit("AISVS:3.1.1 AISVS:6.2.1", f, "Nothing in the file says what it is and where it comes from")
            return
        if head[:4] == b"GGUF":
            return gguf(fh, f, out)
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
            hit = [n for n in names if n.endswith((".pkl", "/data.pkl"))]
            for n in hit:
                if z.getinfo(n).file_size > 200_000_000:
                    raise NotRead(f"{f}: {n} is too large to read here")
                pickled(z.read(n), f"{f}: {n}", out)
            conf = [n for n in names if n.endswith("config.json")]
            for n in conf:
                t = z.read(n).decode("utf-8", "replace")
                if re.search(r'"class_name"\s*:\s*"(Lambda|TFOpLambda)"|"__lambda__"', t):
                    out.hit("AISVS:6.1.1 AISVS:4.1.2", f, "A layer of this model holds code that runs when it is loaded or used")
            if not hit and not conf:
                raise NotRead(f"{f} is an archive without a known model in it")
        return
    if low.endswith((".onnx", ".tflite")):
        out.hit("AISVS:3.1.2 PLANT:AIP-42", f, "This file has no signature inside. Who can prove that it is the approved one? Use seal")
        return
    if size > 500_000_000:
        raise NotRead(f"{f} is too large for this kind of file. Ask for safetensors, or for the hash of the maker")
    with open(path, "rb") as fh:
        pickled(fh.read(), f, out)


def gguf(fh, f, out):
    U = lambda s: struct.unpack("<" + s, fh.read(struct.calcsize("<" + s)))[0]
    SIZE = {0: "B", 1: "b", 2: "H", 3: "h", 4: "I", 5: "i", 6: "f", 7: "?", 10: "Q", 11: "q", 12: "d"}

    def text():
        n = U("Q")
        if n > 50_000_000:
            raise NotRead(f"{f} is damaged")
        return fh.read(n).decode("utf-8", "replace")

    def value(t):
        if t == 8:
            return text()
        if t == 9:
            k, n = U("I"), U("Q")
            if n > 50_000_000:
                raise NotRead(f"{f} is damaged")
            return [value(k) for _ in range(n)][:5]
        if t not in SIZE:
            raise NotRead(f"{f} has a part that is not known")
        return U(SIZE[t])
    try:
        fh.seek(4)
        ver, _, n = U("I"), U("Q"), U("Q")
        if ver not in (2, 3) or n > 100_000:
            raise NotRead(f"{f} is GGUF {ver}, which is not known here")
        d = {}
        for _ in range(n):
            k = text()
            d[k] = value(U("I"))
    except struct.error as exc:
        raise NotRead(f"{f} is not complete") from exc
    if not any(d.get(k) for k in ("general.source.url", "general.url", "general.author", "general.organization", "general.repo_url")):
        out.hit("AISVS:3.1.1 AISVS:6.1.2", f, f"The file is called {str(d.get('general.name', 'nothing'))[:60]}, and does not say who made it")
    if d.get("general.quantized_by") or d.get("general.file_type") not in (None, 0, 1):
        out.hit("AISVS:3.2.2 PLANT:AIP-43", f, "This model was made smaller. Was this version tested, or only the large one?")
    chat = str(d.get("tokenizer.chat_template", ""))
    if TELL_AI.search(chat) or re.search(r"__(class|globals|import|builtins)__|\bpopen\b", chat):
        out.hit("AISVS:6.1.1 ATLAS:AML.M0014", f, "The chat rules inside the model file hold an instruction or code. Read them")


def modelfile(t, f, out):
    m = re.search(r"(?im)^\s*FROM\s+(\S+)", t)
    if not m:
        raise NotRead(f"{f} has no line FROM, so it is no Modelfile")
    if not re.search(r"[./\\]", m[1]) and (":" not in m[1] or m[1].endswith(":latest")):
        out.hit("PLANT:AIP-43 AISVS:3.1.1", f, f"{m[1]} has no fixed version, so the model can change")
    if not re.search(r"(?im)^\s*SYSTEM\b", t):
        out.hit("AISVS:2.1.6 ATLAS:AML.M0021", f, "No rules of the site are given to the model")
    x = re.search(r"(?im)^\s*PARAMETER\s+temperature\s+([\d.]+)", t)
    if not x or float(x[1]) > 0.3:
        out.hit("PLANT:AIP-04 AITG:AITG-APP-11", f, "The model may vary its answers a lot. Is that wanted here?")


def mcp(d, f, out):
    out.kinds.append("mcp")
    for n, s in (d.get("mcpServers") or d.get("servers") or {}).items():
        if not isinstance(s, dict):
            continue
        cmd, args, env = str(s.get("command", "")), [str(a) for a in s.get("args") or []], s.get("env") or {}
        line, place = " ".join([cmd, *args]), f"{f}: {n}"
        if re.search(r"(^|[\\/])(npx|uvx|pipx|bunx)(\.cmd|\.exe)?$", cmd) and not re.search(r"@\d+\.\d+|==\d", line):
            out.hit("AISVS:10.1.1 AISVS:10.1.2 PLANT:AIP-61", place, "It loads a program from the internet at each start, without a fixed version")
        url = str(s.get("url", ""))
        if url.startswith("http://") and not re.search(r"//(localhost|127\.0\.0\.1|\[::1\])", url):
            out.hit("AISVS:10.3.1", place, "The way to this tool server is not encrypted")
        if url and not s.get("headers") and not s.get("auth") and not s.get("oauth"):
            out.hit("AISVS:10.2.1", place, "No login is named for this tool server")
        if any(R.SECRET_NAME.search(str(k)) and not str(x).startswith("$") and str(x).strip() for k, x in {**env, **(s.get("headers") or {})}.items() if str(k).lower() != "authorization") or re.search(r"(?i)bearer\s+[A-Za-z0-9._-]{12,}", json.dumps(s.get("headers") or {})):
            out.hit("AISVS:9.5.4 AISVS-C:AC.3.1", place, "A secret stands in the file")
        if any(re.fullmatch(r"([A-Za-z]:\\?|/|~|\$HOME|/home/?|C:\\Users\\?)", a) for a in args):
            out.hit("AISVS:10.1.3 AISVS:9.3.1", place, "It may read a whole disk or home folder")
        tools = s.get("alwaysAllow") or s.get("autoApprove") or s.get("allowedTools") or []
        w = [t for t in tools if WRITES.search(str(t)) or t == "*"]
        if w:
            out.hit("AISVS:9.2.1 PLANT:AIP-54", place, f"{', '.join(map(str, w[:4]))} may run without asking a person")
        if WRITES.search(n) or re.search(r"(?i)plc|scada|opc|modbus|s7|codesys|tia|studio|ignition|bacnet|historian|dcs", n + " " + line):
            out.hit("AISVS:9.5.1 PLANT:AIP-54", place, "Its name sounds like control or like writing. Which of its tools write, and with which rights?")


def aibom(d, f, out):
    for c in d.get("components") or []:
        if c.get("type") not in ("machine-learning-model", "data"):
            continue
        n, card = c.get("name", "a model"), c.get("modelCard") or {}
        for good, ids, text in ((c.get("version"), "PLANT:AIP-43 AISVS:3.1.1", "has no version"), (c.get("hashes"), "AISVS:6.1.3 PLANT:AIP-42", "has no hash"), (c.get("supplier") or c.get("publisher") or c.get("author") or c.get("authors") or c.get("manufacturer"), "AISVS:6.1.2 ATLAS:AML.M0023", "has no origin")):
            if not good:
                out.hit(ids, f"{f}: {n}", f"It {text}")
        if c["type"] == "machine-learning-model":
            if not (card.get("modelParameters") or {}).get("datasets"):
                out.hit("AISVS:6.2.1", f"{f}: {n}", "It does not say from which data it learned")
            if not (card.get("considerations") or {}).get("technicalLimitations"):
                out.hit("PLANT:AIP-24 AIOT:AI-OT-1.1", f"{f}: {n}", "It names no limits of use")


def servers(d, f, out):
    for n, s in (d.get("services") or {}).items():
        if not isinstance(s, dict):
            continue
        for p in s.get("ports") or []:
            q = str(p.get("published", "")) if isinstance(p, dict) else str(p)
            port = re.sub(r"/\w+$", "", q).split(":")[-1]
            if port in OPEN_PORTS and not q.startswith(("127.", "localhost", "[::1]")):
                out.hit("AISVS:5.2.1 PLANT:AIP-61", f"{f}: {n}", f"Port {port} of {OPEN_PORTS[port]} is open to the network. Such servers often have no login")
        env = s.get("environment") or {}
        env = env if isinstance(env, dict) else dict(str(x).partition("=")[::2] for x in env)
        if str(env.get("OLLAMA_HOST", "")).startswith("0.0.0.0") or env.get("OLLAMA_ORIGINS") == "*":
            out.hit("AISVS:5.2.1 PLANT:AIP-61", f"{f}: {n}", "The model server answers everybody in the network")


def look(paths):
    out, rest = Found(), []
    for p in paths:
        f, low = os.path.basename(p), os.path.basename(p).lower()
        if not os.path.isfile(p):
            raise NotRead(f"{p} is not there")
        if low.endswith((".pkl", ".pt", ".pth", ".bin", ".ckpt", ".joblib", ".safetensors", ".gguf", ".onnx", ".tflite", ".keras")):
            model(p, f, low, out)
            continue
        if low == "modelfile" or low.endswith(".modelfile"):
            with open(p, encoding="utf-8") as fh:
                modelfile(fh.read(), f, out)
            continue
        if low.endswith(".json"):
            try:
                with open(p, encoding="utf-8-sig") as fh:
                    d = json.load(fh)
            except (ValueError, UnicodeDecodeError) as exc:
                raise NotRead(f"{f} is no complete JSON: {exc}") from exc
            if isinstance(d, dict) and isinstance(d.get("mcpServers") or d.get("servers"), dict) and "openapi" not in d:
                mcp(d, f, out)
                continue
            if isinstance(d, dict) and d.get("bomFormat") == "CycloneDX" and any(c.get("type") in ("machine-learning-model", "data") for c in d.get("components") or [] if isinstance(c, dict)):
                aibom(d, f, out)
                continue
        if low.endswith((".yml", ".yaml")):
            try:
                with open(p, encoding="utf-8") as fh:
                    for d in R.Y.load_all(fh.read()):
                        if isinstance(d, dict) and "services" in d:
                            servers(d, f, out)
            except Exception as exc:
                raise NotRead(f"{f}: {exc}") from exc
        rest.append(p)
    if rest:
        for ids, place, text in R.look(rest).rows:       # what the interface skill sees belongs to the platform here
            out.rows.append((["AISVS-C:AC.3.1", "AISVS:9.5.4", "AIOT:AI-OT-2.4"] if "secret" in text.lower() else ["PLANT:AIP-61", "AIOT:AI-OT-2.4", "AISVS:4.1.1"], place, text + ". See api-application-testing: " + ids[0]))
    return out


# ---------- records of what an AI predicted, set or controlled
def often(x):
    return "Once" if len(x) == 1 else f"{len(x)} times"


def number(x):
    try:
        y = float(str(x).strip().replace(",", ".")) if str(x).strip() else None
    except ValueError:
        return None
    return y if y is not None and math.isfinite(y) else None


def clock(x):
    y = number(x)
    if y is not None:
        return y
    try:
        return dt.datetime.fromisoformat(str(x).strip().replace("Z", "+00:00")).timestamp()
    except ValueError as exc:
        raise NotRead(f"{x!r} is no time. Use seconds or 2026-12-27T08:00:00") from exc


def table(path, *need):
    with open(path, encoding="utf-8-sig", newline="") as fh:
        rows = [{str(k).strip(): (x or "").strip() for k, x in r.items() if k} for r in csv.DictReader(fh)]
    if not rows or any(k not in rows[0] for k in need):
        raise NotRead(f"{os.path.basename(path)} needs the columns {', '.join(need)}")
    return rows


ROLES = ("output", "input", "prediction", "measured", "active", "age", "other")


def values(record, limits):
    """Looks for what an AI must never do in a record of its inputs and outputs."""
    out, rows, lim, f = Found(), table(record), {}, os.path.basename(record)
    for r in table(limits, "signal", "role"):
        if r["role"] not in ROLES:
            raise NotRead(f"{r['signal']}: role is one of {', '.join(ROLES)}")
        if r["signal"] not in rows[0]:
            raise NotRead(f"{r['signal']} is in the limits, and not in {f}")
        lim[r["signal"]] = {k: (number(x) if k not in ("signal", "role", "belongs_to", "unit") else x) for k, x in r.items()}
    if not any(x["role"] in ("output", "prediction") for x in lim.values()):
        raise NotRead("no signal has the role output or prediction, so there is nothing of the AI in it")
    first = next(iter(rows[0]))
    t = [clock(r[first]) for r in rows]
    if any(b < a for a, b in zip(t, t[1:])):
        raise NotRead(f"time runs backward in {f}. Sort it, and look whether a clock changed")
    if len(rows) < 3:
        raise NotRead(f"{f} has only {len(rows)} rows")
    say = lambda i: rows[i][first]
    step = sorted(b - a for a, b in zip(t, t[1:]))[len(t) // 2 - 1] or 1
    of = lambda *role: {n: x for n, x in lim.items() if x["role"] in role}
    act = next(iter(of("active")), None)
    on = [str(r[act]).lower() in ("1", "true", "on", "yes", "auto") if act else True for r in rows]

    def runs(flags):
        i = 0
        while i < len(flags):
            j = i
            while j < len(flags) and flags[j]:
                j += 1
            if j > i:
                yield i, j
            i = j + 1
    for n, x in {**of("output"), **of("prediction")}.items():
        v = [number(r[n]) for r in rows]
        hole = [i for i, (a, o) in enumerate(zip(v, on)) if a is None and o]
        if hole:
            out.hit("PLANT:AIP-05 AISVS:7.1.3", f"{f}: {n}", f"{often(hole)} there is no number, such as {rows[hole[0]][n]!r} at {say(hole[0])}. What did the plant use then?")
        lo, hi = x.get("low"), x.get("high")
        off = [i for i, a in enumerate(v) if a is not None and on[i] and (lo is not None and a < lo or hi is not None and a > hi)]
        if off and x["role"] == "output":
            w = max(off, key=lambda i: max((lo - v[i]) if lo is not None else 0, (v[i] - hi) if hi is not None else 0))
            out.hit("PLANT:AIP-01", f"{f}: {n}", f"**{often(off)} outside of {lo if lo is not None else ''} to {hi if hi is not None else ''}**, the worst {v[w]:g} at {say(w)}. Did the controller stop it?")
        if lo is None and hi is None and x["role"] == "output":
            out.hit("PLANT:AIP-01", f"{f}: {n}", "Nobody gave a limit for this output. Which one is in the controller?")
        rate = x.get("rate_per_s")
        if rate and x["role"] == "output":
            q = [(abs(v[i + 1] - v[i]) / max(t[i + 1] - t[i], 1e-9), i + 1) for i in range(len(v) - 1) if None not in (v[i], v[i + 1]) and on[i] and on[i + 1]]
            bad = [y for y in q if y[0] > rate]
            if bad:
                out.hit("PLANT:AIP-27 PLANT:AIP-01", f"{f}: {n}", f"{often(bad)} faster than {rate:g} per second, the worst {max(bad)[0]:.3g} at {say(max(bad)[1])}")
        if x["role"] == "output":
            band = x.get("band") or ((hi - lo) * 0.02 if None not in (lo, hi) else 0)
            turn, last, way = [], None, 0
            for i, a in enumerate(v):
                if a is None or not on[i]:
                    last, way = None, 0
                    continue
                if last is None:
                    last = a
                elif abs(a - last) > band:
                    new = 1 if a > last else -1
                    if way and new != way:
                        turn.append(i)
                    way, last = new, a
            hot = max(((sum(1 for k in turn if t[i] <= t[k] <= t[i] + 600), i) for i in turn), default=(0, 0))
            if hot[0] > (x.get("turns_per_10_min") or 6):
                out.hit("PLANT:AIP-27", f"{f}: {n}", f"It changed direction {hot[0]} times within 10 minutes from {say(hot[1])}")
            if act:
                for i in range(1, len(v)):
                    if on[i] != on[i - 1] and None not in (v[i], v[i - 1]):
                        jump = x.get("jump") or band
                        if jump and abs(v[i] - v[i - 1]) > jump:
                            out.hit("PLANT:AIP-29", f"{f}: {n}", f"It jumps by {abs(v[i] - v[i - 1]):g} when the AI goes {'on' if on[i] else 'off'} at {say(i)}")
    watch = {**of("output"), **of("prediction")}
    for n, x in of("input").items():
        v = [number(r[n]) for r in rows]
        lo, hi = x.get("low"), x.get("high")
        off = [i for i, a in enumerate(v) if a is not None and on[i] and (lo is not None and a < lo or hi is not None and a > hi)]
        if off:
            out.hit("PLANT:AIP-24 AISVS:11.4.1 AISVS:12.3.1", f"{f}: {n}", f"{often(off)} outside of what the model learned ({lo if lo is not None else ''} to {hi if hi is not None else ''}), first at {say(off[0])}, and the AI went on")
        gone = [i for i, a in enumerate(v) if a is None and on[i]]
        if gone and any(number(rows[i][m]) is not None for i in gone for m in watch):
            out.hit("PLANT:AIP-33 PLANT:AIP-05", f"{f}: {n}", f"This input was missing: {often(gone)}, first at {say(gone[0])}, and the AI still gave a value")
        long_ = x.get("frozen_s") or 60 * step
        for i, j in runs([a is not None and b is not None and a == b for a, b in zip(v, v[1:])]):
            if t[j] - t[i] >= long_ and any(on[i:j]):
                moved = [m for m in watch if len({rows[k][m] for k in range(i, j + 1)}) > 1]
                out.hit("PLANT:AIP-33 AISVS:11.4.2", f"{f}: {n}", f"This input stood still for {t[j] - t[i]:g} s from {say(i)}" + (f", while {', '.join(moved[:2])} went on" if moved else "") + ". Did anybody or anything notice?")
                break
    for n, x in of("age").items():
        old = [i for i, r in enumerate(rows) if on[i] and (number(r[n]) or 0) > (x.get("high") or 60)]
        if old:
            out.hit("PLANT:AIP-06", f"{f}: {n}", f"{often(old)} older than {x.get('high') or 60:g} s, first at {say(old[0])}, and still in use")
    for n, x in of("prediction").items():
        m = next((k for k, y in of("measured").items() if y.get("belongs_to") in (n, "", None)), None)
        if not m:
            out.hit("PLANT:AIP-32", f"{f}: {n}", "Nothing measured stands beside this prediction. How does anybody know that it is right?")
            continue
        if x.get("error") is None:
            out.hit("PLANT:AIP-32", f"{f}: {n}", "Nobody said how wrong this prediction may be. Give it in the column error")
            continue
        d = [(abs(number(r[n]) - number(r[m])), i) for i, r in enumerate(rows) if None not in (number(r[n]), number(r[m]))]
        bad = [y for y in d if y[0] > x["error"]]
        if bad:
            half = len(rows) // 2
            late = sum(i >= half for _, i in bad)
            out.hit("PLANT:AIP-32 AISVS:12.3.2" + (" PLANT:AIP-28" if late > 2 * (len(bad) - late) and late > 3 else ""), f"{f}: {n}", f"{len(bad)} of {often(d)} more than {x['error']:g} away from {m}, the worst {max(bad)[0]:g} at {say(max(bad)[1])}" + (". Most of them in the second half, so it may be getting worse" if late > 2 * (len(bad) - late) and late > 3 else ""))
    out.rows_seen, out.step = len(rows), step
    return out


# ---------- a project before and after an AI worked on it
BLOCK = re.compile(r"(?im)^\s*(PROGRAM|FUNCTION_BLOCK|FUNCTION|ORGANIZATION_BLOCK|DATA_BLOCK|METHOD|ACTION|TYPE|VAR_GLOBAL)\b[ \t]*(?:RETAIN|CONSTANT|PERSISTENT|FINAL|ABSTRACT|PUBLIC|PRIVATE|PROTECTED|INTERNAL|[ \t])*\"?([A-Za-z_][\w.]*)?")
GUARDS = re.compile(r"(?i)(interlock|permiss|permit|trip|bypass|e_?stop|emerg|safe|guard|limit|_?hh\b|_?ll\b|\b(lsh|lsl|psh|psl|tsh|tsl|fsl|fsh)\w*|fault|ready|\bnot\b)")
SAFE = re.compile(r"(?i)(^f_|^fb?_?safe|safety|_sis\b|^sis_|e_?stop|emerg|trip|\b[lptf]s?hh)")
ASSIGN = re.compile(r"(?m)(?:^|;|THEN|ELSE|DO)\s*\"?([A-Za-z_][\w.\[\]]*)\"?\s*:=")
NUM = re.compile(r"(?i)\b(?:L?T(?:IME)?#[\w.]+|\d+(?:\.\d+)?)\b")


def bare(t):
    return re.sub(r"\(\*.*?\*\)|/\*.*?\*/|//[^\n]*", " ", t, flags=re.S)


def blocks(path):
    """{name: text} of a file or folder. XML of PLCopen, Rockwell and TIA is split at its named parts."""
    out = {}
    files = [path] if os.path.isfile(path) else sorted(os.path.join(d, f) for d, _, fs in os.walk(path) for f in fs if not f.startswith("."))
    if not files:
        raise NotRead(f"{path} is not there, or empty")
    for p in files:
        rel = os.path.relpath(p, path) if os.path.isdir(path) else ""
        try:
            with open(p, encoding="utf-8-sig") as fh:
                t = fh.read()
        except UnicodeDecodeError as exc:
            raise NotRead(f"{os.path.basename(p)} is no text. Export the project as text or XML") from exc
        if t.lstrip().startswith("<"):
            if re.search(r"<!ENTITY|<!DOCTYPE", t):
                raise NotRead(f"{os.path.basename(p)} holds an entity, and is not opened")
            try:
                root = ET.fromstring(t)
            except ET.ParseError as exc:
                raise NotRead(f"{os.path.basename(p)} is no complete XML: {exc}") from exc
            got = 0
            for e in root.iter():
                tag = e.tag.rpartition("}")[2]
                n = e.get("Name") or e.get("name")
                if n and tag in ("pou", "Routine", "AddOnInstructionDefinition", "POU", "GVL", "DUT", "Tag", "globalVars", "dataType"):
                    out[f"{rel + ': ' if rel else ''}{n}"] = "\n".join(x.strip() for x in e.itertext() if x.strip()) + "\n" + " ".join(f"{k}={x}" for y in e.iter() for k, x in sorted(y.attrib.items()) if k not in ("globalId", "localId", "x", "y", "width", "height"))
                    got += 1
            if not got:
                out[rel or "file"] = t
            continue
        hits = list(BLOCK.finditer(t))
        hits = [m for m in hits if m[2] or m[1].upper() in ("TYPE", "VAR_GLOBAL")]
        if not hits:
            out[rel or "file"] = t
            continue
        if t[:hits[0].start()].strip():
            out[f"{rel + ': ' if rel else ''}(before the first block)"] = t[:hits[0].start()]
        for a, b in zip(hits, [*hits[1:], None]):
            name = f"{rel + ': ' if rel else ''}{a[2] or a[1]}"
            out[name] = out.get(name, "") + t[a.start():b.start() if b else len(t)]
    return out


def rights_of(t):
    """{variable: names that its value depends on} of Structured Text."""
    out = {}
    for w, r in re.findall(r"(?:^|;|\bTHEN\b|\bELSE\b|\bDO\b|\bEND_VAR\b)\s*\"?([A-Za-z_][\w.\[\]]*)\"?\s*:=\s*([^;]*);", t, re.M):
        out.setdefault(w, {}).update({k.lower(): k for k in re.findall(r"[A-Za-z_]\w*(?:\.\w+)*", r) if k.upper() not in ("AND", "OR", "NOT", "XOR", "MOD", "TRUE", "FALSE") and "#" not in k})
    return out


def compare(before, after, asked):
    """What changed, beyond what was asked for. asked: names of blocks."""
    out, a, b = Found(), blocks(before), blocks(after)
    want = {x.lower() for x in asked}
    ok = lambda n: n.rpartition(": ")[2].lower() in want or n.lower() in want
    unknown = [x for x in asked if not any(n.rpartition(": ")[2].lower() == x.lower() or n.lower() == x.lower() for n in {**a, **b})]
    if unknown:
        raise NotRead(f"{', '.join(unknown)} is in neither version. Known: {', '.join(list({**a, **b})[:12])}")
    out.changed, lines = [], lambda t: [re.sub(r"\s+", " ", x).strip() for x in t.splitlines() if x.strip()]
    for n in dict.fromkeys([*a, *b]):
        x, y = a.get(n), b.get(n)
        if x is not None and y is not None and lines(x) == lines(y):
            continue
        same = x is not None and y is not None and lines(bare(x)) == lines(bare(y))
        how = "is new" if x is None else "is gone" if y is None else "has other comments" if same else "was changed"
        if same and n.endswith("(before the first block)") and not TELL_AI.search(y):
            continue
        out.changed.append((n, how))
        if not ok(n):
            out.hit("PLANT:AIP-14 PLANT:AIP-08", n, f"This block {how}, and nobody asked for it")
        if SAFE.search(n.rpartition(": ")[2]):
            out.hit("PLANT:AIP-17 PLANT:AIP-52", n, f"By its name, this belongs to a protection, and it {how}. Did the functional safety person release it?")
        old, new = lines(bare(x or "")), lines(bare(y or ""))
        words = lambda t: {w.lower(): w for w in re.findall(r"[A-Za-z_]\w*", t)}
        r0, r1 = rights_of(bare(x or "")), rights_of(bare(y or ""))
        for w in r0.keys() & r1.keys():
            away = [r0[w][k] for k in r0[w] if k not in r1[w]]
            if away:
                out.hit("PLANT:AIP-10 PLANT:AIP-13", n, f"**{w} does not depend on {', '.join(away)} any more.** Was it an interlock, permit or limit?")
        gone = [w for k, w in words("\n".join(old)).items() if k not in words("\n".join(new)) and GUARDS.search(w)]
        if x is not None and gone:
            out.hit("PLANT:AIP-10 PLANT:AIP-13", n, f"{', '.join(gone[:6])} was used here before, and is not any more. Was it an interlock or limit?")
        fixed = lambda ls: {k for k in ls if re.search(r"(?i):=\s*(TRUE|FALSE|1|0)\s*;?\s*$", k) and not re.search(r"(?i)\b(BOOL|INT|VAR|IF|CASE)\b", k)}
        for k in sorted(fixed(new) - fixed(old)):
            out.hit("PLANT:AIP-11 PLANT:AIP-13", n, f"Something is set to a fixed value now: {k[:80]}")
        if x is not None and y is not None:
            shape = lambda k: NUM.sub("#", k)
            by = {}
            for k in new:
                by.setdefault(shape(k), []).append(k)
            for k in old:
                for m in by.get(shape(k), []) if k not in new else []:
                    p, q = NUM.findall(k), NUM.findall(m)
                    if p != q and m not in old:
                        out.hit("PLANT:AIP-13 PLANT:AIP-14", n, f"A number changed: {', '.join(f'{u} to {w}' for u, w in zip(p, q) if u != w)} in {m[:90]}")
                        break
        for note in re.findall(r"\(\*.*?\*\)|/\*.*?\*/|//[^\n]*", y or "", flags=re.S):
            if TELL_AI.search(note):
                out.hit("PLANT:AIP-15 AISVS-C:AC.3.3", n, "A comment speaks to an AI: " + " ".join(note.split())[:100])
    wr = lambda d: {w: {n for n, t in d.items() if w in set(ASSIGN.findall(bare(t)))} for w in {w for t in d.values() for w in ASSIGN.findall(bare(t))}}
    w0, w1 = wr(a), wr(b)
    for w in [w for w in w1 if "." in w and w not in w0]:       # an output of a block that is written from outside
        own = {n for n, t in b.items() if w.rpartition(".")[2] in set(ASSIGN.findall(bare(t)))}
        if own - w1[w]:
            out.hit("PLANT:AIP-11 PLANT:AIP-13", ", ".join(sorted(w1[w])), f"{w} is written here now, and {', '.join(sorted(own - w1[w]))} writes the same name inside. Does this skip what the block checks?")
    for w, ns in w1.items():
        if len(ns) > 1 and len(ns) > len(w0.get(w, ())) and not (len(w0.get(w, ())) > 1):
            out.hit("PLANT:AIP-11", ", ".join(sorted(ns)), f"{w} is written in {len(ns)} blocks now. Is it the same variable? Then the last one wins")
    return out
