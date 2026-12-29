"""Reads compiled Java: JAR, WAR, EAR, APK, module files and single classes, also archives inside archives. Nothing is loaded or run."""
import base64
import hashlib
import io
import os
import re
import struct
import zipfile

ARCHIVES = (".jar", ".war", ".ear", ".modl", ".aar", ".rar", ".sar", ".kar", ".apk", ".zip", ".esa")
TOP = 400_000_000          # bytes unpacked at most
JAVA = {45: "1.1", 46: "1.2", 47: "1.3", 48: "1.4"}


def java_of(major):
    """The Java version that a class file version belongs to."""
    return JAVA.get(major) or str(major - 44)


class Class:
    """What a class file says about itself."""

    def __init__(self, data):
        if data[:4] != b"\xca\xfe\xba\xbe":
            raise ValueError("not a class file")
        self.minor, self.major = struct.unpack(">HH", data[4:8])
        self.pool, pos = self.constants(data)
        self.flags, this, up, n = struct.unpack(">HHHH", data[pos:pos + 8])
        self.name, self.extends = self.cls(this), self.cls(up) if up else ""
        self.implements = [self.cls(struct.unpack(">H", data[pos + 8 + 2 * i:pos + 10 + 2 * i])[0]) for i in range(n)]
        pos += 8 + 2 * n
        self.fields, pos = self.members(data, pos)
        self.methods, pos = self.members(data, pos)

    def constants(self, data):
        count, pos, pool, i = struct.unpack(">H", data[8:10])[0], 10, {}, 1
        size = {3: 4, 4: 4, 5: 8, 6: 8, 7: 2, 8: 2, 9: 4, 10: 4, 11: 4, 12: 4, 15: 3, 16: 2, 17: 4, 18: 4, 19: 2, 20: 2}
        while i < count:
            tag = data[pos]
            if tag == 1:
                n = struct.unpack(">H", data[pos + 1:pos + 3])[0]
                pool[i] = (1, data[pos + 3:pos + 3 + n].replace(b"\xc0\x80", b"\0").decode("utf-8", "replace"))
                pos += 3 + n
            else:
                n = size[tag]
                pool[i] = (tag, data[pos + 1:pos + 1 + n])
                pos += 1 + n
                if tag in (5, 6):
                    i += 1
            i += 1
        return pool, pos

    def utf(self, i):
        return self.pool.get(i, (1, ""))[1]

    def cls(self, i):
        x = self.pool.get(i)
        return self.utf(struct.unpack(">H", x[1])[0]).replace("/", ".") if x and x[0] == 7 else ""

    def members(self, data, pos):
        out, n = [], struct.unpack(">H", data[pos:pos + 2])[0]
        pos += 2
        for _ in range(n):
            flags, name, desc, k = struct.unpack(">HHHH", data[pos:pos + 8])
            pos += 8
            for _ in range(k):
                size = struct.unpack(">I", data[pos + 2:pos + 6])[0]
                pos += 6 + size
            out.append((flags, self.utf(name), self.utf(desc)))
        return out, pos

    def calls(self):
        """class.method of every method this class can call."""
        out = set()
        for tag, x in self.pool.values():
            if tag in (10, 11):
                c, nt = struct.unpack(">HH", x)
                n = self.pool.get(nt)
                if n and n[0] == 12:
                    out.add(f"{self.cls(c)}.{self.utf(struct.unpack('>H', n[1][:2])[0])}")
        return out

    def texts(self):
        """Every text constant of this class."""
        return [self.utf(struct.unpack(">H", x)[0]) for tag, x in self.pool.values() if tag == 8]


class Archive:
    """One archive: its entries by name, its manifest and what is stated inside."""

    def __init__(self, inner, entries, sizes):
        self.inner, self.entries, self.sizes = inner, entries, sizes
        self.manifest = manifest(entries.get("META-INF/MANIFEST.MF", b"").decode("utf-8", "replace"))[0]
        self.libs = []
        for n, data in entries.items():
            m = re.search(r"META-INF/maven/([^/]+)/([^/]+)/pom\.properties$", n)
            if m:
                v = re.search(rb"^version=(.*)$", data, re.M)
                self.libs.append((m[1], m[2], v[1].decode().strip() if v else ""))

    def classes(self):
        for n, data in self.entries.items():
            if n.endswith(".class"):
                try:
                    yield n, Class(data)
                except (ValueError, KeyError, IndexError, struct.error):
                    continue


def manifest(text):
    """The main part and the parts for each entry."""
    text = re.sub(r"\r\n?|\n", "\n", text).replace("\n ", "")
    parts = [dict(line.split(": ", 1) for line in p.split("\n") if ": " in line) for p in re.split(r"\n\n+", text)]
    return parts[0] if parts else {}, {p["Name"]: p for p in parts[1:] if "Name" in p}


def read_archive(path, limit=4):
    """This archive and the ones inside it, without unpacking anything to disk."""
    with open(path, "rb") as fh:
        data = fh.read(TOP)
    out, spent = [], [0]

    def go(blob, inner, depth):
        try:
            z = zipfile.ZipFile(io.BytesIO(blob))
        except (zipfile.BadZipFile, ValueError, OSError):
            return
        entries, sizes = {}, {}
        for i in z.infolist():
            sizes[i.filename] = i.file_size
            if i.is_dir() or spent[0] + i.file_size > TOP or i.file_size > 60_000_000 or i.compress_size and i.file_size / max(1, i.compress_size) > 2000:
                continue
            spent[0] += i.file_size
            try:
                entries[i.filename] = z.read(i)
            except (RuntimeError, zipfile.BadZipFile, OSError, ValueError, NotImplementedError):
                continue
        out.append(Archive(inner, entries, sizes))
        for n, b in entries.items():
            if depth < limit and n.lower().endswith(ARCHIVES):
                go(b, (inner + "!" if inner else "") + n, depth + 1)
    go(data, "", 0)
    return out


def signature(a):
    """(state, note): not signed, broken, weak or present. The certificate itself is checked by jarsigner, not here."""
    sf = [n for n in a.entries if re.fullmatch(r"META-INF/[^/]+\.SF", n, re.I)]
    block = [n for n in a.entries if re.fullmatch(r"META-INF/[^/]+\.(RSA|DSA|EC)", n, re.I)]
    if not sf or not block:
        return "not signed", ""
    text = a.entries["META-INF/MANIFEST.MF"].decode("utf-8", "replace") if "META-INF/MANIFEST.MF" in a.entries else ""
    parts = manifest(text)[1]
    names = {"SHA-256": hashlib.sha256, "SHA-512": hashlib.sha512, "SHA-384": hashlib.sha384, "SHA1": hashlib.sha1, "SHA-1": hashlib.sha1, "SHA": hashlib.sha1, "MD5": hashlib.md5}
    weak = False
    for n, data in a.entries.items():
        if n.startswith("META-INF/") or n.endswith("/"):
            continue
        p = parts.get(n)
        if p is None:
            return "broken", f"{n} is not covered by the signature"
        got = [(k[:-7], v) for k, v in p.items() if k.endswith("-Digest")]
        for alg, v in got:
            f = names.get(alg)
            if f and base64.b64encode(f(data).digest()).decode() != v.strip():
                return "broken", f"{n} was changed after signing"
        weak = weak or got and all(alg in ("SHA1", "SHA-1", "SHA", "MD5") for alg, _ in got)
    return ("weak", "only MD5 or SHA-1") if weak else ("signed", "")


def names_of(path):
    """Names of the classes in an archive, without reading them."""
    try:
        with zipfile.ZipFile(path) as z:
            return {n for n in z.namelist() if n.endswith(".class") and not n.startswith("META-INF/") and os.path.basename(n) not in ("module-info.class", "package-info.class")}
    except (zipfile.BadZipFile, OSError, ValueError):
        return set()
