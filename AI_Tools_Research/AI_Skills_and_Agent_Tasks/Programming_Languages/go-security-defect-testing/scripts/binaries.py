"""Reads what a compiled Go program says about itself: version of Go, modules, build settings. The file is read, never started."""
import os
import re
import struct

MAGIC = b"\xff Go buildinf:"
KINDS = (b"\x7fELF", b"MZ", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")
LARGEST = 400_000_000


def looks(path):
    """Could this be a program file?"""
    try:
        if os.path.getsize(path) < 4096 or os.path.getsize(path) > LARGEST:
            return False
        with open(path, "rb") as fh:
            return fh.read(4).startswith(KINDS)
    except OSError:
        return False


def parts(raw):
    """[(address, offset, size)] of what is loaded into memory, for ELF, PE and Mach-O."""
    out = []
    try:
        if raw[:4] == b"\x7fELF":
            e, wide = "<" if raw[5] == 1 else ">", raw[4] == 2
            off, size, n = (struct.unpack_from(e + "Q", raw, 32)[0], *struct.unpack_from(e + "HH", raw, 54)) if wide else (struct.unpack_from(e + "I", raw, 28)[0], *struct.unpack_from(e + "HH", raw, 42))
            for i in range(n):
                p = off + i * size
                if struct.unpack_from(e + "I", raw, p)[0] == 1:
                    if wide:
                        o, a, _, s = struct.unpack_from(e + "4Q", raw, p + 8)
                    else:
                        o, a, _, s = struct.unpack_from(e + "4I", raw, p + 4)
                    out.append((a, o, s))
        elif raw[:2] == b"MZ":
            p = struct.unpack_from("<I", raw, 60)[0]
            n, opt = struct.unpack_from("<H", raw, p + 6)[0], struct.unpack_from("<H", raw, p + 20)[0]
            wide = struct.unpack_from("<H", raw, p + 24)[0] == 0x20B
            base = struct.unpack_from("<Q", raw, p + 48)[0] if wide else struct.unpack_from("<I", raw, p + 52)[0]
            for i in range(n):
                _, a, s, o = struct.unpack_from("<4I", raw, p + 24 + opt + i * 40 + 8)
                out.append((base + a, o, s))
        elif raw[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
            wide = raw[0] == 0xCF
            n, p = struct.unpack_from("<I", raw, 16)[0], 32 if wide else 28
            for _ in range(n):
                k, s = struct.unpack_from("<2I", raw, p)
                if k == 0x19:
                    a, _, o, f = struct.unpack_from("<4Q", raw, p + 24)
                    out.append((a, o, f))
                elif k == 1:
                    a, _, o, f = struct.unpack_from("<4I", raw, p + 24)
                    out.append((a, o, f))
                p += s
    except struct.error:
        pass
    return out


def text_at(raw, address, segs, e, size):
    """A Go string that lies at an address: pointer and length."""
    def at(a):
        return next((o + a - b for b, o, s in segs if b <= a < b + s), None)
    kind = e + ("Q" if size == 8 else "I")
    p = at(address)
    if p is None or p + 2 * size > len(raw):
        return b""
    where, n = struct.unpack_from(kind, raw, p)[0], struct.unpack_from(kind, raw, p + size)[0]
    q = at(where)
    return raw[q:q + n] if q is not None and n < 10_000_000 else b""


def varint(raw, p):
    n = shift = 0
    while True:
        b = raw[p]
        n |= (b & 127) << shift
        p += 1
        shift += 7
        if b < 128:
            return n, p


def read(path):
    """{"go", "path", "main", "modules", "settings", "home"} of a Go program, or None when it is none."""
    with open(path, "rb") as fh:
        raw = fh.read(LARGEST)
    return read_bytes(raw)


def read_bytes(raw):
    at = 0
    version = mod = b""
    found = False
    while True:
        at = raw.find(MAGIC, at)
        if at < 0:
            break
        try:
            flags = raw[at + 15]
            if flags & 2:                               # Go 1.18 and later: the texts follow
                n, p = varint(raw, at + 32)
                version, p = raw[p:p + n], p + n
                n, p = varint(raw, p)
                mod = raw[p:p + n]
            else:
                size = raw[at + 14]
                if size in (4, 8):
                    e, segs = ">" if flags & 1 else "<", parts(raw)
                    kind = e + ("Q" if size == 8 else "I")
                    version = text_at(raw, struct.unpack_from(kind, raw, at + 16)[0], segs, e, size)
                    mod = text_at(raw, struct.unpack_from(kind, raw, at + 16 + size)[0], segs, e, size)
        except (IndexError, struct.error):
            version = b""
        if re.match(rb"(go\d|devel)", version):
            found = True
            break
        at += 16
    if not found:
        if b"runtime.main" not in raw and b"Go build ID" not in raw and b"runtime.goexit" not in raw:
            return None
        v = re.search(rb"go1\.\d+(?:\.\d+)?(?:rc\d+|beta\d+)?(?=[^\d.])", raw)
        return {"go": v[0].decode() if v else "", "path": "", "main": None, "modules": [], "settings": {}, "home": home(raw), "exact": False}
    if len(mod) >= 33 and mod[-17:-16] == b"\n":
        mod = mod[16:-16]
    out = {"go": version.decode("utf-8", "replace"), "path": "", "main": None, "modules": [], "settings": {}, "home": home(raw), "exact": True}
    for row in mod.decode("utf-8", "replace").split("\n"):
        f = row.split("\t")
        if f[0] == "path" and len(f) > 1:
            out["path"] = f[1]
        elif f[0] in ("mod", "dep") and len(f) > 2:
            x = {"name": f[1], "version": f[2], "sum": f[3] if len(f) > 3 else "", "replaced": None}
            if f[0] == "mod":
                out["main"] = x
            else:
                out["modules"].append(x)
        elif f[0] == "=>" and len(f) > 2 and out["modules"]:
            out["modules"][-1]["replaced"] = (f[1], f[2])
        elif f[0] == "build" and len(f) > 1:
            k, _, v = f[1].partition("=")
            out["settings"][k] = v.strip('"')
    return out


def home(raw):
    """A folder of the build computer that stands in the file."""
    m = re.search(rb"(?:/home/|/Users/|[A-Z]:/Users/|/root/)[\w.@-]+/[\w./@+-]*?\.go(?=[\x00-\x1f/\"]|$)", raw)
    return m[0].decode("utf-8", "replace")[:160] if m else ""


__all__ = ["looks", "read", "read_bytes"]
