"""Makes small Office files for the tests, so that no file with macros is kept in the catalog. Nothing here is ever opened by Office.

ole(streams)            a compound file
vba_project(modules)    vbaProject.bin with the given source
book(sheets, ...)       .xlsx or .xlsm with cells, settings, names, links and macros
"""
import io
import struct
import zipfile
from xml.sax.saxutils import escape


def ole(streams):
    """A compound file with these streams: {"VBA/dir": bytes}. Everything is stored in normal sectors."""
    tree, order = {"": []}, [("", 5, b"")]
    for path in streams:
        parts = path.split("/")
        for k in range(1, len(parts)):
            folder = "/".join(parts[:k])
            if folder not in tree:
                tree[folder] = []
                tree["/".join(parts[:k - 1])].append(folder)
                order.append((folder, 1, b""))
        tree["/".join(parts[:-1])].append(path)
        order.append((path, 2, streams[path]))
    where = {p: k for k, (p, _, _) in enumerate(order)}
    sectors, fat, starts = [], [], {}

    def store(data):
        if not data:
            return 0xFFFFFFFE
        first = len(sectors)
        for k in range(0, len(data), 512):
            sectors.append(data[k:k + 512].ljust(512, b"\0"))
            fat.append(len(sectors))
        fat[-1] = 0xFFFFFFFE
        return first
    for path, kind, data in order:
        if kind == 2:
            starts[path] = store(data.ljust(4096, b"\0"))        # 4096 and more: never in the small sectors
    rows = []
    for path, kind, data in order:
        kids = sorted(tree.get(path, []), key=lambda p: (len(p.rsplit("/", 1)[-1]), p.rsplit("/", 1)[-1].upper()))
        child = where[kids[0]] if kids else 0xFFFFFFFF
        parent = path.rsplit("/", 1)[0] if "/" in path else ""
        mates = sorted(tree.get(parent, []), key=lambda p: (len(p.rsplit("/", 1)[-1]), p.rsplit("/", 1)[-1].upper())) if path else []
        at = mates.index(path) if path else 0
        right = where[mates[at + 1]] if path and at + 1 < len(mates) else 0xFFFFFFFF
        name = ("Root Entry" if not path else path.rsplit("/", 1)[-1]).encode("utf-16-le")
        rows.append(name.ljust(64, b"\0") + struct.pack("<HBB", len(name) + 2, 5 if not path else kind, 1) + struct.pack("<III", 0xFFFFFFFF, right, child) + bytes(16) + bytes(4) + bytes(16)
                    + struct.pack("<IQ", starts.get(path, 0xFFFFFFFE), max(len(data), 4096) if kind == 2 else 0))
    first_dir = store(b"".join(rows))
    need = 1
    while (len(fat) + need) * 4 > need * 512:
        need += 1
    fat_at = len(sectors)
    table = fat + [0xFFFFFFFD] * need
    table += [0xFFFFFFFF] * (need * 128 - len(table))
    raw = struct.pack(f"<{len(table)}I", *table)
    sectors += [raw[k:k + 512] for k in range(0, len(raw), 512)]
    head = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(16) + struct.pack("<HHHHH", 0x3E, 3, 0xFFFE, 9, 6) + bytes(6) + struct.pack("<IIIIIIIII", 0, need, first_dir, 0, 4096, 0xFFFFFFFE, 0, 0xFFFFFFFE, 0)
    head += struct.pack("<109I", *[fat_at + k if k < need else 0xFFFFFFFF for k in range(109)])
    return head + b"".join(sectors)


def compress(data):
    """The packing of VBA source, with literals only."""
    out = b"\x01"
    for k in range(0, max(len(data), 1), 3600):
        part = data[k:k + 3600]
        body = b"".join(b"\0" + part[j:j + 8] for j in range(0, len(part), 8))
        out += struct.pack("<H", (len(body) - 1) & 0x0FFF | 0xB000) + body
    return out


def scramble(data, seed=0x10):
    """The reverse of office.unscramble."""
    version, key = 2, 0xDF
    out = [seed, seed ^ version, seed ^ key]
    b1, b2, last = out[2], out[1], key

    def put(v):
        nonlocal b1, b2, last
        x = v ^ (b2 + last & 0xFF)
        out.append(x)
        b2, b1, last = b1, x, v
    for _ in range((seed & 6) // 2):
        put(7)
    for v in struct.pack("<I", len(data)) + data:
        put(v)
    return bytes(out).hex().upper()


def vba_project(modules, password=False, listed=None, refs=()):
    """modules: {name: (source, kind, bytes that Office keeps beside the source)}"""
    def rec(rid, body):
        return struct.pack("<HI", rid, len(body)) + body
    d = rec(0x01, struct.pack("<I", 1)) + rec(0x02, struct.pack("<I", 1033)) + rec(0x14, struct.pack("<I", 1033)) + rec(0x03, struct.pack("<H", 1252)) + rec(0x04, b"VBAProject") + rec(0x05, b"") + rec(0x40, b"")
    d += rec(0x06, b"") + rec(0x3D, b"") + rec(0x07, struct.pack("<I", 0)) + rec(0x08, struct.pack("<I", 0)) + struct.pack("<HIIH", 0x09, 4, 1, 1) + rec(0x0C, b"") + rec(0x3C, b"")
    for r in refs:
        d += rec(0x16, b"Ref") + rec(0x3E, "Ref".encode("utf-16-le")) + rec(0x0D, struct.pack("<I", len(r)) + r.encode() + bytes(6))
    d += rec(0x0F, struct.pack("<H", len(modules))) + rec(0x13, struct.pack("<H", 0xFFFF))
    streams, project = {}, 'ID="{00000000-0000-0000-0000-000000000000}"\r\n'
    for name, (source, kind, cache) in modules.items():
        d += rec(0x19, name.encode()) + rec(0x47, name.encode("utf-16-le")) + rec(0x1A, name.encode()) + rec(0x32, name.encode("utf-16-le")) + rec(0x1C, b"") + rec(0x48, b"") + rec(0x31, struct.pack("<I", len(cache)))
        d += rec(0x1E, struct.pack("<I", 0)) + rec(0x2C, struct.pack("<H", 0xFFFF)) + rec(0x21 if kind == "Module" else 0x22, b"") + rec(0x2B, b"")
        streams["VBA/" + name] = cache + compress(('Attribute VB_Name = "' + name + '"\r\n' + source.replace("\n", "\r\n")).encode("cp1252"))
        if listed is None or name in listed:
            project += f"{kind}={name}" + ("/&H00000000" if kind == "Document" else "") + "\r\n"
    d += rec(0x10, b"")
    project += 'Name="VBAProject"\r\nCMG="' + scramble(struct.pack("<I", 1 if password else 0)) + '"\r\nDPB="' + scramble(b"\x01" * 29 if password else b"\0") + '"\r\nGC="' + scramble(b"\xff") + '"\r\n'
    return ole({"VBA/dir": compress(d), "VBA/_VBA_PROJECT": b"\xcc\x61\xff\xff\0\0\0", **streams, "PROJECT": project.encode("cp1252")})


def book(sheets, macros=None, names=None, calc="", links=(), connections="", protect=False, date1904=False, more=None):
    """sheets: {name: ({"A1": 5, "B1": "=A1*2", "C1": "#REF!"}, {"state": .., "protected": .., "validation": "A1", "hidden_cols": 3, "kind": "macro"})}"""
    buf = io.BytesIO()
    main = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    rel, doc = "http://schemas.openxmlformats.org/package/2006/relationships", "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        kinds = '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Default Extension="bin" ContentType="application/vnd.ms-office.vbaProject"/>'
        kinds += f'<Override PartName="/xl/workbook.xml" ContentType="application/vnd.{"ms-excel.sheet.macroEnabled" if macros else "openxmlformats-officedocument.spreadsheetml.sheet"}.main+xml"/>'
        wb, rels = "", ""
        for k, (name, (cells, how)) in enumerate(sheets.items(), 1):
            rows = {}
            for ref, v in cells.items():
                n = int("".join(c for c in ref if c.isdigit()))
                rows.setdefault(n, []).append((ref, v))
            body = ""
            for n in sorted(rows):
                body += f'<row r="{n}">'
                for ref, v in sorted(rows[n], key=lambda x: (len(x[0]), x[0])):
                    if isinstance(v, str) and v.startswith("="):
                        body += f'<c r="{ref}"><f>{escape(v[1:])}</f><v>1</v></c>'
                    elif isinstance(v, str) and v.startswith("#"):
                        body += f'<c r="{ref}" t="e"><v>{v}</v></c>'
                    elif isinstance(v, str):
                        body += f'<c r="{ref}" t="inlineStr"><is><t>{escape(v)}</t></is></c>'
                    else:
                        body += f'<c r="{ref}"><v>{v}</v></c>'
                body += "</row>"
            cols = f'<cols><col min="{how["hidden_cols"]}" max="{how["hidden_cols"]}" hidden="1" width="9"/></cols>' if how.get("hidden_cols") else ""
            tail = ('<sheetProtection sheet="1"/>' if how.get("protected") else "") + (f'<dataValidations count="1"><dataValidation type="decimal" showErrorMessage="1" sqref="{how["validation"]}"><formula1>0</formula1><formula2>9</formula2></dataValidation></dataValidations>' if how.get("validation") else "")
            macro = how.get("kind") == "macro"
            z.writestr(f"xl/worksheets/sheet{k}.xml", f'<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="{main}">{cols}<sheetData>{body}</sheetData>{tail}</worksheet>')
            kinds += f'<Override PartName="/xl/worksheets/sheet{k}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
            wb += f'<sheet name="{escape(name)}" sheetId="{k}" r:id="rId{k}"' + (f' state="{how["state"]}"' if how.get("state") else "") + "/>"
            rels += f'<Relationship Id="rId{k}" Type="{"http://schemas.microsoft.com/office/2006/relationships/xlMacrosheet" if macro else doc + "/worksheet"}" Target="worksheets/sheet{k}.xml"/>'
        n = len(sheets)
        for j, to in enumerate(links, 1):
            z.writestr(f"xl/externalLinks/externalLink{j}.xml", f'<externalLink xmlns="{main}" xmlns:r="{doc}"><externalBook r:id="rId1"/></externalLink>')
            z.writestr(f"xl/externalLinks/_rels/externalLink{j}.xml.rels", f'<Relationships xmlns="{rel}"><Relationship Id="rId1" Type="{doc}/externalLinkPath" Target="{escape(to)}" TargetMode="External"/></Relationships>')
        if macros:
            rels += f'<Relationship Id="rId{n + 1}" Type="http://schemas.microsoft.com/office/2006/relationships/vbaProject" Target="vbaProject.bin"/>'
            z.writestr("xl/vbaProject.bin", macros)
        if connections:
            z.writestr("xl/connections.xml", f'<connections xmlns="{main}">{connections}</connections>')
        defined = "".join(f'<definedName name="{a}"' + (' hidden="1"' if h else "") + f">{escape(t)}</definedName>" for a, (t, h) in (names or {}).items())
        z.writestr("xl/workbook.xml", f'<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="{main}" xmlns:r="{doc}"><workbookPr{" date1904=" + chr(34) + "1" + chr(34) if date1904 else ""}/>{"<workbookProtection lockStructure=" + chr(34) + "1" + chr(34) + "/>" if protect else ""}'
                   f'<sheets>{wb}</sheets>{"<definedNames>" + defined + "</definedNames>" if defined else ""}<calcPr {calc}/></workbook>')
        z.writestr("xl/_rels/workbook.xml.rels", f'<Relationships xmlns="{rel}">{rels}</Relationships>')
        z.writestr("_rels/.rels", f'<Relationships xmlns="{rel}"><Relationship Id="rId1" Type="{doc}/officeDocument" Target="xl/workbook.xml"/></Relationships>')
        z.writestr("[Content_Types].xml", f'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">{kinds}</Types>')
        for name, body in (more or {}).items():
            z.writestr(name, body)
    return buf.getvalue()


def program(imports=("MSVBVM60.DLL",), flags=0, text="Provider=SQLOLEDB;Password=plant4711;"):
    """The head of a Windows program with a list of imports, without any code."""
    names = b""
    table, at = b"", 0x1000 + 20 * (len(imports) + 1)
    for n in imports:
        table += struct.pack("<IIIII", 0, 0, 0, at + len(names), 0)
        names += n.encode() + b"\0"
    body = table + bytes(20) + names + text.encode("utf-16-le")
    body = body.ljust(1024, b"\0")
    dirs = [(0, 0)] * 16
    dirs[1] = (0x1000, 20 * (len(imports) + 1))
    opt = struct.pack("<HBBIIIIII", 0x10B, 6, 0, 0, 1024, 0, 0, 0x1000, 0x2000) + struct.pack("<IIIHHHHHHIIIIHHIIIIII", 0x400000, 0x1000, 0x200, 4, 0, 1, 0, 4, 0, 0, 0x3000, 0x400, 0, 2, flags, 0, 0, 0, 0, 0, 16)
    opt += b"".join(struct.pack("<II", *x) for x in dirs)
    head = b"MZ" + bytes(58) + struct.pack("<I", 64) + b"PE\0\0" + struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, len(opt), 0x102) + opt
    head += b".data\0\0\0" + struct.pack("<IIIIIIHHI", len(body), 0x1000, len(body), 0x400, 0, 0, 0, 0, 0x40000040)
    return head.ljust(0x400, b"\0") + body
