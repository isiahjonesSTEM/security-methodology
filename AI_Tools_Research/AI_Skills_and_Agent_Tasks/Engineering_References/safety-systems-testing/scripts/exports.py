"""What an export says about a safety program apart from its logic. Used by safety.py. It reads files and connects to nothing."""
import difflib
import re


def tag(e):
    return e.tag.rsplit("}", 1)[-1]


def facts(root):
    """Lock, signature, level, forces, standard tags that enter the safety task, and inhibited modules of a Rockwell L5X export."""
    if tag(root) != "RSLogix5000Content":
        raise ValueError("only an L5X export of Rockwell can be read this way. For others, fill in the state file by hand")
    out, info = {"product": "Rockwell Logix", "software": root.get("SoftwareRevision", ""), "export": root.get("ExportDate", "")}, None
    for e in root.iter():
        t = tag(e)
        if t == "Controller" and "controller" not in out:
            out.update(controller=e.get("Name", ""), processor=e.get("ProcessorType", ""), firmware=".".join(x for x in (e.get("MajorRev"), e.get("MinorRev")) if x))
        elif t == "SafetyInfo":
            info = e
    if info is None:
        raise ValueError("this export has no safety part. Is it the whole controller, exported from a safety project?")
    sig = (info.get("SafetySignature") or "").strip()
    yes = lambda k: {"true": True, "false": False}.get((info.get(k) or "").lower())
    exists = yes("SafetySignatureExists") if info.get("SafetySignatureExists") else yes("SafetySigned") if info.get("SafetySigned") else bool(sig and re.search(r"[1-9a-z]", sig.split("#")[-1], re.I))
    out.update(signature=sig if exists else "", signed=exists, locked=yes("SafetyLocked"), run_protect=yes("SignatureRunModeProtect"), level=info.get("SafetyLevel", ""))
    text = "".join(x.text or "" for x in info if tag(x) == "SafetyTagMap")
    out["mapped"] = [tuple(y.strip() for y in x.split("=", 1)) for x in text.split(",") if "=" in x]      # safety tag, standard tag
    out["programs"] = [e.get("Name") for e in root.iter() if tag(e) == "Program" and e.get("Class") == "Safety"]
    out["inhibited"] = [e.get("Name") for e in root.iter() if tag(e) == "Module" and (e.get("Inhibited") or "").lower() == "true"]
    logic = {e.get("Name"): "\n".join(x.text or "" for x in e.iter() if tag(x) == "Text") for e in root.iter() if tag(e) == "Program" and e.get("Class") == "Safety"}
    out["used"] = [(a, b, [p for p, c in logic.items() if re.search(rf"(?<![\w.]){re.escape(a)}(?!\w)", c)]) for a, b in out["mapped"]]
    return out


def units(got):
    """Pieces of logic from platforms.read, by kind and place, as lines that can be compared."""
    out = {}
    for kind, place, code in got:
        place = re.sub(r"^.*?[\\/](?=[^\\/]*$)", "", str(place))
        out.setdefault((kind, place), []).append(re.sub(r"[ \t]+", " ", str(code)).strip())
    return {k: "\n".join(v) for k, v in out.items()}


def differences(old, new):
    """[(what, place, lines that went, lines that came)]. The order inside of a piece counts, because it changes the result."""
    a, b, out = units(old), units(new), []
    for k in sorted(set(a) | set(b), key=str):
        x, y = a.get(k), b.get(k)
        if x == y:
            continue
        gone, came = [], []
        for line in difflib.ndiff((x or "").splitlines(), (y or "").splitlines()):
            if line.startswith("- "):
                gone.append(line[2:].strip())
            elif line.startswith("+ "):
                came.append(line[2:].strip())
        out.append(("new" if x is None else "gone" if y is None else "changed", k[1], [g for g in gone if g], [c for c in came if c]))
    return out
