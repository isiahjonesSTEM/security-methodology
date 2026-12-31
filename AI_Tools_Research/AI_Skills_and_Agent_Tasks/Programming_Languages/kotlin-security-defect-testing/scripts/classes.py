"""Reads finished files: JAR, AAR, APK, AAB and single classes, also archives inside archives, with DEX, the binary manifest, native libraries and signatures. Nothing is loaded or run."""
import base64
import hashlib
import io
import os
import re
import struct
import zipfile

ARCHIVES = (".jar", ".war", ".ear", ".modl", ".aar", ".apk", ".aab", ".apks", ".xapk", ".zip")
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
            m = re.search(r"META-INF/((?:androidx|com\.google\.android\.material|android\.arch)[\w.]*)_([\w.-]+)\.version$", n)
            if m and len(data) < 60 and re.match(rb"\s*\d", data):
                self.libs.append((m[1], m[2], data.decode("ascii", "replace").strip()))
            if n.rsplit("/", 1)[-1] == "kotlin-tooling-metadata.json":
                v = re.search(rb'"buildPluginVersion"\s*:\s*"([\d.]+[\w.-]*)"', data)
                if v:
                    self.libs.append(("org.jetbrains.kotlin", "kotlin-gradle-plugin", v[1].decode()))
            if n.endswith("app-metadata.properties"):
                v = re.search(rb"androidGradlePluginVersion=([\d.]+\S*)", data)
                if v:
                    self.libs.append(("com.android.tools.build", "gradle", v[1].decode()))
        m = re.match(r"(kotlin-stdlib|kotlin-reflect)$", self.manifest.get("Implementation-Title", ""))
        if m and self.manifest.get("Implementation-Version"):
            self.libs.append(("org.jetbrains.kotlin", m[1], self.manifest["Implementation-Version"].split("-release")[0]))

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


# ---- Android: DEX

class Dex:
    """The texts, classes and functions that a DEX file names."""

    def __init__(self, data):
        if data[:4] != b"dex\n":
            raise ValueError("not a DEX file")
        self.version = data[4:7].decode("ascii", "replace")
        n, at = struct.unpack("<II", data[56:64])
        if n > 5_000_000:
            raise ValueError("not a DEX file")
        self.strings = [self.text(data, off) for off in struct.unpack(f"<{n}I", data[at:at + 4 * n])]
        n, at = struct.unpack("<II", data[64:72])
        types = [self.strings[i] for i in struct.unpack(f"<{n}I", data[at:at + 4 * n])]
        n, at = struct.unpack("<II", data[88:96])
        self.calls = set()
        for i in range(n):
            c, _, name = struct.unpack("<HHI", data[at + 8 * i:at + 8 * i + 8])
            self.calls.add(f"{self.plain(types[c])}.{self.strings[name]}")
        n, at = struct.unpack("<II", data[96:104])
        self.classes = {self.plain(types[struct.unpack("<I", data[at + 32 * i:at + 32 * i + 4])[0]]) for i in range(n)}

    @staticmethod
    def text(data, off):
        while data[off] & 0x80:                     # the length in letters
            off += 1
        end = data.index(b"\0", off + 1)
        return data[off + 1:end].replace(b"\xc0\x80", b"\0").decode("utf-8", "replace")

    @staticmethod
    def plain(t):
        return t[1:-1].replace("/", ".") if t.startswith("L") else t


# ---- Android: the binary manifest

NAMES = {0x01010003: "name", 0x0101000f: "debuggable", 0x01010010: "exported", 0x01010006: "permission", 0x01010009: "protectionLevel", 0x01010280: "allowBackup", 0x010104ec: "usesCleartextTraffic", 0x01010272: "testOnly", 0x0101020c: "minSdkVersion", 0x01010270: "targetSdkVersion", 0x01010527: "networkSecurityConfig",
         0x01010018: "authorities", 0x0101001b: "grantUriPermissions", 0x01010007: "readPermission", 0x01010008: "writePermission", 0x0101001d: "launchMode", 0x01010012: "taskAffinity", 0x0101021c: "versionName", 0x0101021b: "versionCode"}


def axml(data):
    """[(name of the element, {attribute: value}, depth)] of a binary XML file."""
    kind, head, size = struct.unpack("<HHI", data[:8])
    if kind != 3:
        raise ValueError("not a binary XML file")
    pos, pool, ids, out, depth = head, [], [], [], 0
    while pos + 8 <= min(size, len(data)):
        kind, head, n = struct.unpack("<HHI", data[pos:pos + 8])
        if n < 8:
            break
        if kind == 1:
            pool = strings(data, pos)
        elif kind == 0x180:
            ids = list(struct.unpack(f"<{(n - head) // 4}I", data[pos + head:pos + head + (n - head) // 4 * 4]))
        elif kind == 0x102:
            at = pos + head
            name = struct.unpack("<I", data[at + 4:at + 8])[0]
            start, width, count = struct.unpack("<HHH", data[at + 8:at + 14])
            got = {}
            for i in range(count):
                a = at + start + i * width
                _, key, raw = struct.unpack("<III", data[a:a + 12])
                typ, val = struct.unpack("<xxxBI", data[a + 12:a + 20])
                k = NAMES.get(ids[key], pool[key]) if key < len(ids) else pool[key]
                got[k] = pool[raw] if raw != 0xffffffff and raw < len(pool) else pool[val] if typ == 3 and val < len(pool) else (val != 0) if typ == 0x12 else f"@0x{val:08x}" if typ == 1 else val
            out.append((pool[name], got, depth))
            depth += 1
        elif kind == 0x103:
            depth -= 1
        pos += n
    return out


def strings(data, at):
    n, _, flags, start = struct.unpack("<IIII", data[at + 8:at + 24])
    out = []
    for off in struct.unpack(f"<{n}I", data[at + 28:at + 28 + 4 * n]):
        p = at + start + off
        if flags & 0x100:
            p += 2 if data[p] & 0x80 else 1
            size = data[p]
            p += 1
            if size & 0x80:
                size = (size & 0x7f) << 8 | data[p]
                p += 1
            out.append(data[p:p + size].decode("utf-8", "replace"))
        else:
            size = struct.unpack("<H", data[p:p + 2])[0]
            p += 2
            if size & 0x8000:
                size = (size & 0x7fff) << 16 | struct.unpack("<H", data[p:p + 2])[0]
                p += 2
            out.append(data[p:p + 2 * size].decode("utf-16-le", "replace"))
    return out


def fields(data):
    """[(number, value)] of a protobuf message: how a bundle (AAB) keeps its manifest."""
    pos, out = 0, []

    def number(p):
        v = shift = 0
        while True:
            b = data[p]
            v |= (b & 0x7f) << shift
            p, shift = p + 1, shift + 7
            if not b & 0x80:
                return v, p
    while pos < len(data):
        key, pos = number(pos)
        how = key & 7
        if how == 0:
            v, pos = number(pos)
        elif how == 2:
            n, pos = number(pos)
            v, pos = data[pos:pos + n], pos + n
        elif how in (1, 5):
            n = 8 if how == 1 else 4
            v, pos = data[pos:pos + n], pos + n
        else:
            raise ValueError("not a protobuf message")
        out.append((key >> 3, v))
    return out


def proto(data, depth=0):
    """The same list as axml(), from the manifest of a bundle."""
    out = []
    for n, v in fields(data):
        if n != 1:
            continue
        name, got, kids = "", {}, []
        for k, w in fields(v):
            if k == 3:
                name = w.decode("utf-8", "replace")
            elif k == 4:
                a = {i: j for i, j in fields(w)}
                val = a.get(3, b"").decode("utf-8", "replace")
                got[a.get(2, b"").decode("utf-8", "replace")] = {"true": True, "false": False}.get(val, int(val) if re.fullmatch(r"\d{1,9}", val) else val)
            elif k == 5:
                kids.append(w)
        out.append((name, got, depth))
        for w in kids:
            out += proto(w, depth + 1)
    return out


def app_manifest(a):
    """The manifest of a finished app, or None."""
    for n in ("AndroidManifest.xml", "base/manifest/AndroidManifest.xml"):
        data = a.entries.get(n)
        if data:
            try:
                return axml(data) if data[:2] == b"\x03\x00" else None if data[:1] in b"<\xef" else proto(data)
            except (ValueError, IndexError, struct.error, KeyError):
                return None
    return None


def signing(path):
    """The ways this app is signed: v1, v2, v3, and whether it is the debug key."""
    with open(path, "rb") as fh:
        data = fh.read(TOP)
    out, blocks = [], b""
    end = data.rfind(b"PK\x05\x06")
    if end >= 0:
        start = struct.unpack("<I", data[end + 16:end + 20])[0]
        if data[start - 16:start] == b"APK Sig Block 42":
            size = struct.unpack("<Q", data[start - 24:start - 16])[0]
            blocks = data[start - size:start - 24]
            pos = 0
            while pos + 12 <= len(blocks):
                n, key = struct.unpack("<QI", blocks[pos:pos + 12])
                out += {0x7109871a: ["v2"], 0xf05368c0: ["v3"], 0x1b93ad61: ["v3.1"]}.get(key, [])
                pos += 8 + n
    cert = blocks
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for n in z.namelist():
                if re.fullmatch(r"META-INF/[^/]+\.(RSA|DSA|EC)", n, re.I):
                    out.append("v1")
                    cert += z.read(n)
    except (zipfile.BadZipFile, RuntimeError, OSError):
        pass
    return sorted(set(out)), b"Android Debug" in cert


# ---- native libraries

def elf(data):
    """What a native library says about itself: 64 bits, the size of its pages, and the protections."""
    if data[:4] != b"\x7fELF" or data[5] != 1:
        raise ValueError("not a library for little-endian processors")
    big = data[4] == 2
    off = struct.unpack("<Q", data[32:40])[0] if big else struct.unpack("<I", data[28:32])[0]
    width, count = struct.unpack("<HH", data[54:58] if big else data[42:46])
    align, relro, stack = [], False, None
    for i in range(count):
        p = data[off + i * width:off + (i + 1) * width]
        kind = struct.unpack("<I", p[:4])[0]
        flags = struct.unpack("<I", p[4:8] if big else p[24:28])[0]
        if kind == 1:
            align.append(struct.unpack("<Q", p[48:56])[0] if big else struct.unpack("<I", p[28:32])[0])
        elif kind == 0x6474e552:
            relro = True
        elif kind == 0x6474e551:
            stack = bool(flags & 1)
    return {"bits": 64 if big else 32, "align": min(align) if align else 0, "relro": relro, "executable_stack": stack is not False, "canary": b"__stack_chk_fail" in data}
