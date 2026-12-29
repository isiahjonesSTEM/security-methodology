"""Opens Office files and other compound files without Office and without running anything: VBA source, how it is stored, sheets, formulas, links and protection.

Python standard library only. Read, never written.
"""
import io
import re
import struct
import xml.etree.ElementTree as ET
import zipfile

MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
LIMIT = 80_000_000
PASSWORDS = ("", "password", "Password", "1234", "12345", "123456", "admin", "test", "secret", "plc", "scada", "excel", "vba", "macro", "abc", "0000", "1111")


class Damaged(ValueError):
    """The file is not what it says it is."""


class Ole:
    """A compound file: storages and streams, as in .xls, .doc, vbaProject.bin and many HMI and CAD files."""
    def __init__(self, data):
        if data[:8] != MAGIC or len(data) < 512:
            raise Damaged("not a compound file")
        self.data = data
        self.shift, mini = struct.unpack_from("<HH", data, 30)
        self.size, self.msize = 1 << self.shift, 1 << mini
        if self.shift not in (9, 12):
            raise Damaged("unknown sector size")
        first_dir, _, self.cutoff, first_mini, _, difat, ndifat = struct.unpack_from("<IIIIIII", data, 48)
        fats = [x for x in struct.unpack_from("<109I", data, 76) if x < 0xFFFFFFFC]
        seen = set()
        while difat < 0xFFFFFFFC and difat not in seen and ndifat < 10000:
            seen.add(difat)
            part = self.sector(difat)
            row = struct.unpack(f"<{len(part) // 4}I", part)
            fats += [x for x in row[:-1] if x < 0xFFFFFFFC]
            difat = row[-1]
        self.fat = []
        for s in fats:
            part = self.sector(s)
            self.fat += struct.unpack(f"<{len(part) // 4}I", part)
        self.minifat = []
        part = self.chain(first_mini) if first_mini < 0xFFFFFFFC else b""
        self.minifat = list(struct.unpack(f"<{len(part) // 4}I", part[:len(part) // 4 * 4]))
        rows = self.chain(first_dir)
        self.entries = []
        for k in range(0, len(rows) - 127, 128):
            r = rows[k:k + 128]
            n = struct.unpack_from("<H", r, 64)[0]
            name = r[:max(0, min(n, 64) - 2)].decode("utf-16-le", "replace")
            kind = r[66]
            left, right, child = struct.unpack_from("<III", r, 68)
            start, size = struct.unpack_from("<IQ", r, 116)
            if self.shift == 9:
                size &= 0xFFFFFFFF
            self.entries.append((name, kind, left, right, child, start, size))
        self.streams = {}
        self.mini = b""
        if self.entries:
            root = self.entries[0]
            self.mini = self.chain(root[5]) if root[5] < 0xFFFFFFFC else b""
            self.walk(root[4], "", set())

    def walk(self, k, path, seen):
        todo = [(k, path)]
        while todo:
            k, path = todo.pop()
            if k >= len(self.entries) or k in seen:
                continue
            seen.add(k)
            name, kind, left, right, child, start, size = self.entries[k]
            todo += [(left, path), (right, path)]
            if kind == 2:
                self.streams[path + name] = (start, size)
            elif kind == 1:
                todo.append((child, path + name + "/"))

    def sector(self, n):
        at = (n + 1) << self.shift
        return self.data[at:at + self.size]

    def chain(self, n):
        out, seen = [], set()
        while n < 0xFFFFFFFC and n not in seen:
            seen.add(n)
            out.append(self.sector(n))
            n = self.fat[n] if n < len(self.fat) else 0xFFFFFFFE
        return b"".join(out)

    def read(self, path):
        start, size = self.streams[path]
        if size > LIMIT:
            raise Damaged(f"{path} is too large")
        if size >= self.cutoff:
            return self.chain(start)[:size]
        out, seen, n = [], set(), start
        while n < 0xFFFFFFFC and n not in seen:
            seen.add(n)
            out.append(self.mini[n * self.msize:(n + 1) * self.msize])
            n = self.minifat[n] if n < len(self.minifat) else 0xFFFFFFFE
        return b"".join(out)[:size]


def decompress(data):
    """The packing of VBA source (MS-OVBA 2.4.1)."""
    if not data or data[0] != 1:
        raise Damaged("not packed VBA source")
    out, pos = bytearray(), 1
    while pos + 1 < len(data):
        head = struct.unpack_from("<H", data, pos)[0]
        if head >> 12 & 7 != 3:                     # no part begins here: the rest of the sector
            break
        end, packed = min(len(data), pos + (head & 0x0FFF) + 3), head >> 15
        pos += 2
        start = len(out)
        if not packed:
            out += data[pos:pos + 4096]
            pos += 4096
            continue
        while pos < end:
            flags = data[pos]
            pos += 1
            for bit in range(8):
                if pos >= end:
                    break
                if not flags >> bit & 1:
                    out.append(data[pos])
                    pos += 1
                    continue
                if pos + 1 >= len(data):
                    break
                token = struct.unpack_from("<H", data, pos)[0]
                pos += 2
                done = len(out) - start
                bits = 4
                while 1 << bits < done:
                    bits += 1
                low = 0xFFFF >> bits
                length, back = (token & low) + 3, (token >> (16 - bits)) + 1
                if back > len(out):
                    raise Damaged("packed VBA source is damaged")
                for _ in range(length):
                    out.append(out[-back])
        pos = end
    return bytes(out)


def unscramble(text):
    """The bytes behind CMG, DPB and GC in the PROJECT stream (MS-OVBA 2.4.3)."""
    raw = bytes.fromhex(text)
    seed, version, key = raw[0], raw[0] ^ raw[1], raw[0] ^ raw[2]
    del version
    skip = (seed & 6) // 2
    b1, b2, last, out = raw[2], raw[1], key, bytearray()
    for x in raw[3:]:
        v = x ^ (b2 + last & 0xFF)
        b2, b1, last = b1, x, v
        out.append(v)
    out = out[skip:]
    size = struct.unpack_from("<I", out, 0)[0]
    return bytes(out[4:4 + size])


class Vba:
    """The VBA project in a compound file."""
    def __init__(self, ole, base=""):
        self.modules, self.refs, self.settings, self.problems = [], [], {}, []
        self.codepage, self.locked, self.password, self.hidden = "cp1252", False, None, []
        d = decompress(ole.read(base + "VBA/dir"))
        pos, now = 0, None
        while pos + 6 <= len(d):
            rid, size = struct.unpack_from("<HI", d, pos)
            pos += 6
            if rid == 0x0009:
                size = 6
            body = d[pos:pos + size]
            pos += size
            if rid == 0x0003 and size >= 2:
                n = struct.unpack("<H", body[:2])[0]
                self.codepage = {10000: "mac_roman", 65001: "utf-8"}.get(n, f"cp{n}")
                try:
                    "".encode(self.codepage)
                except LookupError:
                    self.codepage = "cp1252"
            elif rid in (0x000D, 0x000E, 0x0033):
                self.refs.append(re.sub(r"^[^*]*(?=\*)", "", body.decode(self.codepage, "replace")).strip("\0"))
            elif rid == 0x0019:
                now = {"name": body.decode(self.codepage, "replace"), "stream": "", "offset": 0, "class": False}
                self.modules.append(now)
            elif now is not None and rid == 0x001A:
                now["stream"] = body.decode(self.codepage, "replace")
            elif now is not None and rid == 0x0032:
                now["stream"] = body.decode("utf-16-le", "replace") or now["stream"]
            elif now is not None and rid == 0x0031 and size == 4:
                now["offset"] = struct.unpack("<I", body)[0]
            elif now is not None and rid == 0x0022:
                now["class"] = True
        for m in self.modules:
            path = base + "VBA/" + m["stream"]
            if path not in ole.streams:
                path = next((p for p in ole.streams if p.lower() == path.lower()), None)
            m["source"], m["cache"] = "", b""
            if path is None:
                self.problems.append(f"module {m['name']} is listed and not there")
                continue
            raw = ole.read(path)
            try:
                m["source"] = decompress(raw[m["offset"]:]).decode(self.codepage, "replace").replace("\r\n", "\n").replace("\r", "\n")
            except Damaged as exc:
                self.problems.append(f"module {m['name']}: {exc}")
            m["cache"] = raw[:m["offset"]]
            m["cache_text"] = [t.decode("latin-1") for t in re.findall(rb"[\x20-\x7e]{6,}", raw[:m["offset"]])]
        self.stray = sorted(p[len(base) + 4:] for p in ole.streams if p.startswith(base + "VBA/") and p[len(base) + 4:].lower() not in {"dir", "_vba_project"} | {m["stream"].lower() for m in self.modules} and not re.match(r"__SRP_", p[len(base) + 4:]))
        text = ole.read(base + "PROJECT").decode(self.codepage, "replace") if base + "PROJECT" in ole.streams else ""
        self.project = text
        kinds = {"Document": "document", "Class": "class", "BaseClass": "form", "Module": "module"}
        listed = {}
        for line in text.splitlines():
            k, _, v = line.partition("=")
            if k in kinds:
                listed[v.split("/")[0].lower()] = kinds[k]
            elif v.startswith('"') and k in ("CMG", "DPB", "GC"):
                try:
                    self.settings[k] = unscramble(v.strip('"'))
                except (ValueError, IndexError, struct.error):
                    self.settings[k] = None
        for m in self.modules:
            m["kind"] = listed.get(m["name"].lower(), "class" if m["class"] else "module")
            if text and m["name"].lower() not in listed:
                self.hidden.append(m["name"])
        cmg = self.settings.get("CMG")
        self.locked = bool(cmg and cmg[0] & 1)
        dpb = self.settings.get("DPB")
        self.has_password = bool(dpb and dpb != b"\0")


def projects(ole):
    """Every VBA project in a compound file."""
    return [Vba(ole, p[:-len("VBA/dir")]) for p in sorted(ole.streams) if p.endswith("VBA/dir") and (p == "VBA/dir" or p[:-len("VBA/dir")].endswith("/"))]


class Cell:
    __slots__ = ("ref", "row", "col", "value", "formula", "kind", "style", "locked")

    def __init__(self, ref, row, col, value, formula, kind, style):
        self.ref, self.row, self.col, self.value, self.formula, self.kind, self.style, self.locked = ref, row, col, value, formula, kind, style, True


class Sheet:
    def __init__(self, name, state, kind):
        self.name, self.state, self.kind = name, state, kind
        self.cells, self.protected, self.validated, self.hidden_rows, self.hidden_cols, self.links = {}, None, [], [], [], []


class Book:
    """What a workbook holds besides its macros."""
    def __init__(self):
        self.sheets, self.names, self.external, self.connections, self.calc, self.protection = [], {}, [], [], {}, None
        self.signed = self.encrypted = False
        self.parts, self.custom, self.write_password, self.macro_sheets = [], [], False, []
        self.vba, self.ole, self.problems, self.templates = [], [], [], []


def col_number(letters):
    n = 0
    for c in letters:
        n = n * 26 + ord(c) - 64
    return n


def col_letters(n):
    out = ""
    while n:
        n, r = divmod(n - 1, 26)
        out = chr(65 + r) + out
    return out


REF = re.compile(r"(\$?)([A-Z]{1,3})(\$?)(\d{1,7})(?![\w(])")


def outside_texts(formula, change):
    """Apply change to the parts of a formula that are neither text nor a sheet name in quotes."""
    out = []
    for k, part in enumerate(re.split(r"(\"(?:[^\"]|\"\")*\"|'(?:[^']|'')*')", formula)):
        out.append(part if k % 2 else change(part))
    return "".join(out)


def relative(formula, row, col):
    """The formula with places relative to its own cell, so that copies of one formula look the same."""
    def one(m):
        if m.start() and (m.string[m.start() - 1].isalnum() or m.string[m.start() - 1] in "_."):
            return m[0]
        c, r = col_number(m[2]), int(m[4])
        return ("C" + str(c) if m[1] else f"C[{c - col}]") + ("R" + str(r) if m[3] else f"R[{r - row}]")
    return outside_texts(formula, lambda s: REF.sub(one, s))


def moved(formula, down, right):
    """A shared formula at another cell."""
    def one(m):
        if m.start() and (m.string[m.start() - 1].isalnum() or m.string[m.start() - 1] in "_."):
            return m[0]
        c = m[2] if m[1] else col_letters(max(1, col_number(m[2]) + right))
        r = m[4] if m[3] else str(max(1, int(m[4]) + down))
        return m[1] + c + m[3] + r
    return outside_texts(formula, lambda s: REF.sub(one, s))


def tag(e):
    return e.tag.rsplit("}", 1)[-1]


def xml(z, name):
    info = z.getinfo(name)
    if info.file_size > LIMIT:
        raise Damaged(f"{name} is too large")
    data = z.read(name)
    if b"<!DOCTYPE" in data[:2000] or b"<!ENTITY" in data[:4000]:
        raise Damaged(f"{name} declares its own entities, which Office never does")
    return ET.fromstring(data)


def rels(z, part):
    """Name of the part behind each id, and whether it is outside of the file."""
    folder, _, name = part.rpartition("/")
    path = f"{folder}/_rels/{name}.rels" if folder else f"_rels/{name}.rels"
    out = {}
    if path in z.namelist():
        for r in xml(z, path):
            to = r.get("Target", "")
            if r.get("TargetMode") != "External":
                to = to.lstrip("/") if to.startswith("/") else re.sub(r"[^/]+/\.\./", "", f"{folder}/{to}" if folder else to)
            out[r.get("Id")] = (to, r.get("TargetMode") == "External", r.get("Type", "").rsplit("/", 1)[-1])
    return out


def open_zip(data):
    """A Book from .xlsx, .xlsm, .xlam, .docm, .pptm and their family."""
    b = Book()
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        names = b.parts = z.namelist()
        for n in names:
            low = n.lower()
            if low.endswith("vbaproject.bin") or low.endswith("/vbadata.xml") and False:
                try:
                    b.vba += projects(Ole(z.read(n)))
                except (Damaged, struct.error, IndexError, KeyError) as exc:
                    b.problems.append(f"{n}: {exc}")
            if "vbaprojectsignature" in low and low.endswith(".bin"):
                b.signed = True
            if "customui" in low and low.endswith(".xml"):
                b.custom.append((n, z.read(n)[:200000].decode("utf-8", "replace")))
            if "/embeddings/" in low:
                b.ole.append(n)
            if low.endswith(".rels"):
                try:
                    for to, out, kind in rels_of(z, n):
                        if out and kind in ("attachedTemplate", "oleObject", "frame", "externalLinkPath", "image", "subDocument"):
                            b.templates.append((n, kind, to))
                except (ET.ParseError, Damaged) as exc:
                    b.problems.append(f"{n}: {exc}")
        if "xl/workbook.xml" in names:
            workbook(z, b)
        elif "xl/workbook.bin" in names:
            b.problems.append("binary workbook (.xlsb): macros are read, cells and formulas are not. Save a copy as .xlsm to check them")
    return b


def rels_of(z, path):
    return [(r.get("Target", ""), r.get("TargetMode") == "External", r.get("Type", "").rsplit("/", 1)[-1]) for r in xml(z, path)]


def workbook(z, b):
    names = set(z.namelist())
    top = xml(z, "xl/workbook.xml")
    where = rels(z, "xl/workbook.xml")
    shared = []
    if "xl/sharedStrings.xml" in names:
        for si in xml(z, "xl/sharedStrings.xml"):
            shared.append("".join(t.text or "" for t in si.iter() if tag(t) == "t"))
    unlocked, formats = set(), {}
    if "xl/styles.xml" in names:
        own = {}
        for part in xml(z, "xl/styles.xml"):
            if tag(part) == "numFmts":
                own = {x.get("numFmtId"): x.get("formatCode", "") for x in part}
            if tag(part) == "cellXfs":
                for k, xf in enumerate(part):
                    formats[k] = own.get(xf.get("numFmtId"), xf.get("numFmtId", "0"))
                    if any(tag(p) == "protection" and p.get("locked") in ("0", "false") for p in xf):
                        unlocked.add(k)
    for e in top:
        t = tag(e)
        if t == "sheets":
            for s in e:
                rid = next((v for k, v in s.attrib.items() if k.endswith("}id")), "")
                to, _, kind = where.get(rid, ("", False, ""))
                sh = Sheet(s.get("name", "?"), s.get("state", "visible"), "macro" if "acro" in kind else "chart" if kind == "chartsheet" else "dialog" if kind == "dialogsheet" else "sheet")
                b.sheets.append(sh)
                if to in names:
                    try:
                        cells(z, to, sh, shared, unlocked, formats)
                    except (ET.ParseError, Damaged, ValueError) as exc:
                        b.problems.append(f"sheet {sh.name}: {exc}")
        elif t == "definedNames":
            for d in e:
                b.names[d.get("name", "?")] = ((d.text or "").strip(), d.get("hidden") in ("1", "true"))
        elif t == "calcPr":
            b.calc.update(e.attrib)
        elif t == "workbookProtection":
            b.protection = dict(e.attrib)
        elif t == "fileSharing":
            b.write_password = True
        elif t == "workbookPr" and e.get("date1904") in ("1", "true"):
            b.calc["date1904"] = "1"
    b.formats = formats
    for n in sorted(names):
        if re.match(r"xl/externalLinks/externalLink\d+\.xml$", n):
            for to, _, kind in rels(z, n).values():
                b.external.append((n, to))
            for x in xml(z, n):
                if tag(x) == "ddeLink":
                    b.external.append((n, f"DDE {x.get('ddeService')}|{x.get('ddeTopic')}"))
        if n == "xl/connections.xml":
            for c in xml(z, n):
                text = " ".join(x.get("connection", "") + " " + x.get("url", "") + " " + x.get("command", "") for x in c.iter())
                b.connections.append((c.get("name", "?"), text.strip(), c.get("refreshOnLoad") in ("1", "true"), c.get("savePassword") in ("1", "true"), c.get("interval")))


def cells(z, part, sh, shared, unlocked, formats):
    groups = {}
    for e in xml(z, part):
        t = tag(e)
        if t == "sheetProtection":
            sh.protected = dict(e.attrib)
        elif t == "dataValidations":
            for v in e:
                sh.validated.append((v.get("sqref", ""), v.get("type", "any"), v.get("showErrorMessage") in ("1", "true"), v.get("errorStyle", "stop")))
        elif t == "cols":
            sh.hidden_cols += [int(c.get("min", 0)) for c in e if c.get("hidden") in ("1", "true")]
        elif t == "sheetData":
            for row in e:
                if row.get("hidden") in ("1", "true"):
                    sh.hidden_rows.append(int(row.get("r", 0)))
                for c in row:
                    ref = c.get("r", "")
                    m = re.match(r"([A-Z]+)(\d+)$", ref)
                    if not m:
                        continue
                    r, k, kind, style = int(m[2]), col_number(m[1]), c.get("t", "n"), int(c.get("s", 0))
                    value = formula = None
                    for x in c:
                        if tag(x) == "v":
                            value = x.text
                        elif tag(x) == "is":
                            value = "".join(y.text or "" for y in x.iter() if tag(y) == "t")
                        elif tag(x) == "f":
                            formula = x.text or ""
                            if x.get("t") == "shared":
                                if formula:
                                    groups[x.get("si")] = (formula, r, k)
                                elif x.get("si") in groups:
                                    f, r0, k0 = groups[x.get("si")]
                                    formula = moved(f, r - r0, k - k0)
                    if kind == "s" and value is not None and int(value) < len(shared):
                        value = shared[int(value)]
                    if value is not None or formula is not None:
                        cell = sh.cells[r, k] = Cell(ref, r, k, value, formula, "text" if kind in ("s", "str", "inlineStr") else "error" if kind == "e" else "bool" if kind == "b" else "number", style)
                        cell.locked = style not in unlocked


def open_old(data):
    """A Book from .xls, .doc, .ppt and other compound files."""
    ole = Ole(data)
    b = Book()
    b.parts = sorted(ole.streams)
    b.signed = "\x05DigitalSignature" in "".join(ole.streams) or any("_signatures" in p.lower() for p in ole.streams)
    b.encrypted = "EncryptedPackage" in ole.streams
    b.ole = sorted({p.split("/")[0] + "/" + p.split("/")[1] for p in ole.streams if p.startswith("ObjectPool/") and p.count("/") > 1})
    try:
        b.vba = projects(ole)
    except (Damaged, struct.error, IndexError, KeyError) as exc:
        b.problems.append(str(exc))
    name = "Workbook" if "Workbook" in ole.streams else "Book" if "Book" in ole.streams else None
    if name:
        d, pos = ole.read(name), 0
        while pos + 4 <= len(d):
            rid, size = struct.unpack_from("<HH", d, pos)
            body = d[pos + 4:pos + 4 + size]
            pos += 4 + size
            if rid == 0x2F:
                b.encrypted = True
                break
            if rid == 0x85 and size >= 8:
                state, kind, n = body[4] & 3, body[5], body[6]
                text = body[8:8 + n * 2].decode("utf-16-le", "replace") if body[7] & 1 else body[8:8 + n].decode("latin-1")
                b.sheets.append(Sheet(text, ("visible", "hidden", "veryHidden", "hidden")[state], {0: "sheet", 1: "macro", 2: "chart", 6: "module"}.get(kind, "sheet")))
            if rid == 0x0A:
                break
        b.problems.append("old workbook (.xls): macros and the list of sheets are read, cells and formulas are not. Save a copy as .xlsm to check them")
    return b


def open_book(data):
    if data[:8] == MAGIC:
        return open_old(data)
    if data[:4] == b"PK\x03\x04":
        return open_zip(data)
    raise Damaged("neither an Office file nor a compound file")
