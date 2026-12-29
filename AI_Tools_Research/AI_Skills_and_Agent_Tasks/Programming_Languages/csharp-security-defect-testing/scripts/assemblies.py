#!/usr/bin/env python3
"""Reads compiled .NET files (DLL, EXE, NuGet packages and archives with them) as data. Nothing is loaded or run.

  python3 assemblies.py FILE_OR_FOLDER [...] [--json]

Shows the name, version, target framework, references, native functions, dangerous parts, debug build, signatures and
protection flags of each file. It reads the metadata tables of ECMA-335, so it works for every .NET language and version.
Exit codes: 0 = done, 1 = something could not be read
"""
import argparse
import io
import json
import os
import re
import struct
import sys
import zipfile

BINARY = (".dll", ".exe", ".winmd", ".netmodule")
ARCHIVES = (".nupkg", ".snupkg", ".zip", ".vsix", ".msix", ".appx", ".xap", ".aprx", ".appxbundle")
TOP = 400_000_000           # bytes unpacked at most

# columns of each metadata table: 2 or 4 = that many bytes, S G B = heap index, a number in brackets = table, a name = coded index
CODED = {"TypeDefOrRef": (2, (2, 1, 27)), "HasConstant": (2, (4, 8, 23)), "HasCustomAttribute": (5, (6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42, 44, 43)), "HasFieldMarshal": (1, (4, 8)), "HasDeclSecurity": (2, (2, 6, 32)),
         "MemberRefParent": (3, (2, 1, 26, 6, 27)), "HasSemantics": (1, (20, 23)), "MethodDefOrRef": (1, (6, 10)), "MemberForwarded": (1, (4, 6)), "Implementation": (2, (38, 35, 39)), "CustomAttributeType": (3, (None, None, 6, 10, None)), "ResolutionScope": (2, (0, 26, 35, 1)), "TypeOrMethodDef": (1, (2, 6))}
TABLES = {0: "2 S G G G", 1: "ResolutionScope S S", 2: "4 S S TypeDefOrRef [4] [6]", 3: "[4]", 4: "2 S B", 5: "[6]", 6: "4 2 2 S B [8]", 7: "[8]", 8: "2 2 S", 9: "[2] TypeDefOrRef", 10: "MemberRefParent S B", 11: "2 HasConstant B", 12: "HasCustomAttribute CustomAttributeType B", 13: "HasFieldMarshal B",
          14: "2 HasDeclSecurity B", 15: "2 4 [2]", 16: "4 [4]", 17: "B", 18: "[2] [20]", 19: "[20]", 20: "2 S TypeDefOrRef", 21: "[2] [23]", 22: "[23]", 23: "2 S B", 24: "2 [6] HasSemantics", 25: "[2] MethodDefOrRef MethodDefOrRef", 26: "S", 27: "B", 28: "2 MemberForwarded S [26]", 29: "4 [4]",
          30: "4 4", 31: "4", 32: "4 2 2 2 2 4 B S S", 33: "4", 34: "4 4 4", 35: "2 2 2 2 4 B S S B", 36: "4 [35]", 37: "4 4 4 [35]", 38: "4 S B", 39: "4 4 S S Implementation", 40: "4 4 S Implementation", 41: "[2] [2]", 42: "2 2 TypeOrMethodDef S", 43: "MethodDefOrRef B", 44: "[42] TypeDefOrRef"}


class Assembly:
    """What a compiled .NET file says about itself. Raises ValueError when the file is something else."""

    def __init__(self, data):
        self.data = data
        if data[:2] != b"MZ" or len(data) < 0x100:
            raise ValueError("no Windows program file")
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe:pe + 4] != b"PE\0\0":
            raise ValueError("no Windows program file")
        self.machine, count, self.stamp, _, _, size, self.kind = struct.unpack_from("<HHIIIHH", data, pe + 4)
        opt = pe + 24
        magic = struct.unpack_from("<H", data, opt)[0]
        self.wide = magic == 0x20B
        self.subsystem, self.protection = struct.unpack_from("<HH", data, opt + 68)
        first = opt + (112 if self.wide else 96)
        n = struct.unpack_from("<I", data, first - 4)[0]
        dirs = [struct.unpack_from("<II", data, first + 8 * i) if i < n else (0, 0) for i in range(16)]
        self.sections = [struct.unpack_from("<8sIIII", data, opt + size + 40 * i) for i in range(count)]
        if any(x[4] + x[3] > len(data) for x in self.sections if x[3]):
            raise ValueError("the file is cut off")
        self.authenticode = dirs[4][1] > 0
        self.managed = dirs[14][1] > 0
        self.bundle = b"\x8b\x12\x02\xb9\x6a\x61\x20\x38\x72\x7b\x93\x02\x14\xd7\xa0\x32\x13\xf5\xb9\xe6\xef\xae\x33\x18\xee\x3b\x2d\xce\x24\xb3\x6a\xae" in data
        self.name = self.version = self.framework = self.runtime = ""
        self.references, self.members, self.native, self.types, self.offered, self.debug, self.strong, self.il_only, self.key, self.attributes, self.methods = [], set(), [], [], [], False, False, True, b"", {}, []
        if not self.managed:
            return
        cor = self.at(dirs[14][0])
        _, _, _, meta, meta_size, flags, _, _, _, strong, strong_size = struct.unpack_from("<IHHIIIIIIII", data, cor)
        self.il_only, self.strong = bool(flags & 1), bool(flags & 8) and strong_size > 0
        self.metadata(self.at(meta))

    def at(self, rva):
        for _, vsize, va, raw_size, raw in self.sections:
            if va <= rva < va + max(vsize, raw_size):
                return rva - va + raw
        raise ValueError("address outside of the file")

    def metadata(self, pos):
        d = self.data
        if d[pos:pos + 4] != b"BSJB":
            raise ValueError("the metadata is damaged or hidden")
        n = struct.unpack_from("<I", d, pos + 12)[0]
        self.runtime = d[pos + 16:pos + 16 + n].split(b"\0")[0].decode("ascii", "replace")
        p = pos + 16 + n
        count = struct.unpack_from("<H", d, p + 2)[0]
        p += 4
        heaps = {}
        for _ in range(count):
            off, size = struct.unpack_from("<II", d, p)
            end = d.index(b"\0", p + 8)
            heaps[d[p + 8:end].decode("ascii", "replace")] = (pos + off, size)
            p = p + 8 + ((end - p - 8) // 4 + 1) * 4
        self.strings, self.blobs, self.user = (heaps.get(k, (0, 0)) for k in ("#Strings", "#Blob", "#US"))
        t = heaps.get("#~") or heaps.get("#-")
        if not t:
            raise ValueError("no metadata tables")
        self.tables(t[0])

    def tables(self, p):
        d = self.data
        heap, valid = d[p + 6], struct.unpack_from("<Q", d, p + 8)[0]
        p += 24
        rows = {}
        for i in range(64):
            if valid >> i & 1:
                rows[i] = struct.unpack_from("<I", d, p)[0]
                p += 4
        if any(i not in TABLES for i in rows):
            raise ValueError("unknown metadata tables")
        wide = {"S": 4 if heap & 1 else 2, "G": 4 if heap & 2 else 2, "B": 4 if heap & 4 else 2}

        def width(c):
            if c in wide:
                return wide[c]
            if c[0] == "[":
                return 4 if rows.get(int(c[1:-1]), 0) > 0xFFFF else 2
            if c in CODED:
                bits, of = CODED[c]
                return 4 if max((rows.get(x, 0) for x in of if x is not None), default=0) >= 1 << 16 - bits else 2
            return int(c)
        self.rows, self.shape = {}, {i: [width(c) for c in TABLES[i].split()] for i in rows}
        for i in sorted(rows):
            size = sum(self.shape[i])
            if p + size * rows[i] > len(d):
                raise ValueError("the metadata tables are cut off")
            self.rows[i] = (p, rows[i], size)
            p += size * rows[i]
        self.read()

    def table(self, i):
        """Every row of a table as a tuple of numbers."""
        if i not in self.rows:
            return
        p, n, size = self.rows[i]
        fmt = "<" + "".join("I" if w == 4 else "H" for w in self.shape[i])
        for k in range(n):
            yield struct.unpack_from(fmt, self.data, p + k * size)

    def text(self, i):
        start = self.strings[0] + i
        return self.data[start:self.data.index(b"\0", start)].decode("utf-8", "replace")

    def blob(self, i):
        return self.sized(self.blobs[0] + i)[0]

    def sized(self, p):
        d, b = self.data, self.data[p]
        if b < 0x80:
            n, h = b, 1
        elif b < 0xC0:
            n, h = (b & 0x3F) << 8 | d[p + 1], 2
        else:
            n, h = (b & 0x1F) << 24 | d[p + 1] << 16 | d[p + 2] << 8 | d[p + 3], 4
        return d[p + h:p + h + n], p + h + n

    def read(self):
        types = [(self.text(ns), self.text(nm)) for _, nm, ns in self.table(1)]
        full = [f"{a}.{b}" if a else b for a, b in types]
        own = [(self.text(ns), self.text(nm), flags) for flags, nm, ns, *_ in self.table(2)]
        self.types = [f"{a}.{b}" if a else b for a, b, _ in own if b != "<Module>"]
        self.offered = [(a, b) for a, b, flags in own if flags & 7 == 1]            # public, and not inside another class
        modules = [self.text(nm) for nm, in self.table(26)]
        member = []
        for parent, nm, _ in self.table(10):
            what, i = parent & 7, (parent >> 3) - 1
            owner = full[i] if what == 1 and 0 <= i < len(full) else ""
            member.append((owner, self.text(nm)))
        self.members = {f"{a}.{b}" for a, b in member if a} | set(full)
        self.methods = [self.text(r[3]) for r in self.table(6)]
        for _, _, nm, scope in self.table(28):
            if 0 < scope <= len(modules):
                self.native.append((modules[scope - 1], self.text(nm)))
        for h in self.table(32):
            self.name, self.version, self.key = self.text(h[7]), ".".join(map(str, h[1:5])), self.blob(h[6]) if h[6] else b""
        for r in self.table(35):
            self.references.append((self.text(r[6]), ".".join(map(str, r[:4]))))
        for owner, kind, value in self.table(12):
            what, i = kind & 7, (kind >> 3) - 1
            if what != 3 or not 0 <= i < len(member):
                continue
            on = CODED["HasCustomAttribute"][1][owner & 31] if owner & 31 < 22 else None
            if on != 32 or not value:
                continue
            name, v = member[i][0].split(".")[-1].replace("Attribute", ""), self.blob(value)
            if name == "Debuggable":
                self.debug = len(v) >= 6 and bool(struct.unpack_from("<I", v, 2)[0] & 0x100) if len(v) >= 8 else len(v) >= 4 and v[3] == 1
            elif len(v) > 3 and v[:2] == b"\1\0" and v[2] != 0xFF and name in ("TargetFramework", "AssemblyInformationalVersion", "AssemblyFileVersion", "AssemblyCompany", "AssemblyProduct", "AssemblyConfiguration"):
                self.attributes[name] = self.sized_text(v)
        self.framework = self.attributes.get("TargetFramework", "")

    @staticmethod
    def sized_text(v):
        n, h = (v[2], 3) if v[2] < 0x80 else ((v[2] & 0x3F) << 8 | v[3], 4)
        return v[h:h + n].decode("utf-8", "replace")

    def texts(self):
        """Every text that the code of the file holds."""
        p, end = self.user[0] + 1, self.user[0] + self.user[1]
        while p < end:
            v, q = self.sized(p)
            if len(v) > 1:
                yield v[:-1].decode("utf-16-le", "replace")
            p = q if q > p else p + 1

    def target(self):
        """The target as a short name: net48, netcoreapp3.1, net8.0, netstandard2.0; without the mark, only the runtime is known."""
        m = re.match(r"(\.NET\w+),Version=v([\d.]+)(?:,Profile=(\w+))?", self.framework)
        if m:
            kind, v = m[1], m[2]
            if kind == ".NETFramework":
                return "net" + v.replace(".", "")
            if kind == ".NETStandard":
                return "netstandard" + v
            if kind == ".NETCoreApp":
                return ("net" if int(v.split(".")[0]) >= 5 else "netcoreapp") + v
            return kind[1:] + v
        core = next((v for n, v in self.references if n in ("mscorlib", "System.Runtime")), "")
        return {"v1.0": "net10", "v1.1": "net11", "v2.0": "net20 to net35", "v4.0": "net40"}.get(self.runtime[:4], "") if self.runtime else core

    def missing_protection(self):
        """Protection of Windows that is not switched on in this file."""
        need = [("ASLR", 0x40), ("DEP", 0x100)] + ([("control flow guard", 0x4000)] if not self.il_only or not self.managed else [])
        return [n for n, bit in need if not self.protection & bit]

    def hidden(self):
        """Signs that names or code were made unreadable."""
        odd = sum(1 for n in self.types + self.methods if n and not n.startswith("<") and not n.startswith(".") and not re.search(r"[\w]", n, re.ASCII))
        marks = [t for t in self.types if re.search(r"(?i)confuser|dotfuscator|obfuscat|smartassembly|reactor|babel|eazfuscator|SuppressIldasm|cryptoobfuscator", t)]
        marks += [m for m in self.members if re.search(r"(?i)SuppressIldasm", m)]
        return marks[:3] or ([f"{odd} names without letters"] if odd > max(5, len(self.types + self.methods) // 10) else [])


# parts that need a look when there is no source: member or type -> what it does
DANGER = {"System.Runtime.Serialization.Formatters.Binary.BinaryFormatter": "BinaryFormatter", "System.Runtime.Serialization.NetDataContractSerializer": "NetDataContractSerializer", "System.Web.UI.LosFormatter": "LosFormatter", "System.Web.UI.ObjectStateFormatter": "ObjectStateFormatter",
          "System.Runtime.Serialization.Formatters.Soap.SoapFormatter": "SoapFormatter", "System.Runtime.Remoting.RemotingConfiguration": "Remoting", "System.Runtime.Remoting.Channels.Tcp.TcpChannel": "Remoting over TCP", "System.Runtime.Remoting.Channels.Http.HttpChannel": "Remoting over HTTP",
          "System.Diagnostics.Process.Start": "starts programs", "System.Reflection.Assembly.LoadFrom": "loads assemblies from a path", "System.Reflection.Assembly.LoadFile": "loads assemblies from a path", "System.Reflection.Assembly.Load": "loads assemblies",
          "System.CodeDom.Compiler.CodeDomProvider": "compiles code while it runs", "Microsoft.CSharp.CSharpCodeProvider": "compiles code while it runs", "System.Security.Cryptography.DESCryptoServiceProvider": "DES", "System.Security.Cryptography.DES": "DES", "System.Security.Cryptography.RC2CryptoServiceProvider": "RC2",
          "System.Net.ServicePointManager.set_ServerCertificateValidationCallback": "own check of certificates", "System.Security.Cryptography.MD5CryptoServiceProvider": "MD5", "System.Web.Script.Serialization.JavaScriptSerializer": "JavaScriptSerializer"}


def open_file(data, name=""):
    """An Assembly, or None when it is no program file at all."""
    try:
        return Assembly(data)
    except (struct.error, IndexError, KeyError) as exc:
        raise ValueError(f"damaged or protected: {type(exc).__name__}") from exc


def inside_archive(data, name, depth=0, left=None):
    """(path inside, bytes) of every program file in a package, also in packages inside packages."""
    left = left if left is not None else [TOP]
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for i in z.infolist():
                low = i.filename.lower()
                if not low.endswith(BINARY + ARCHIVES + (".nuspec", ".ps1", ".psm1", ".targets", ".props", ".pdb")):
                    continue
                left[0] -= i.file_size
                if left[0] < 0:
                    return
                body = z.read(i)
                if low.endswith(ARCHIVES) and depth < 3:
                    yield from ((f"{i.filename}!{p}", b) for p, b in inside_archive(body, i.filename, depth + 1, left))
                else:
                    yield i.filename, body
    except (zipfile.BadZipFile, RuntimeError, OSError, NotImplementedError, EOFError):
        return


def read(path):
    """[(name inside or '', Assembly or None, error)] of one file on the disk."""
    with open(path, "rb") as fh:
        data = fh.read()
    rows = inside_archive(data, path) if path.lower().endswith(ARCHIVES) else [("", data)]
    for inner, body in rows:
        if inner and not inner.lower().endswith(BINARY):
            continue
        try:
            yield inner, open_file(body), ""
        except ValueError as exc:
            yield inner, None, str(exc)


def describe(a):
    return {"name": a.name, "version": a.version, "file_version": a.attributes.get("AssemblyFileVersion", ""), "product_version": a.attributes.get("AssemblyInformationalVersion", ""), "maker": a.attributes.get("AssemblyCompany", ""), "target": a.target() if a.managed else "", "managed": a.managed, "only_il": a.il_only,
            "debug_build": a.debug, "strong_name": a.strong, "signature": a.authenticode, "missing_protection": a.missing_protection(), "references": [f"{n} {v}" for n, v in a.references], "native_functions": sorted({f"{m}!{f}" for m, f in a.native}),
            "look_at": sorted({w for k, w in DANGER.items() if k in a.members}), "hidden": a.hidden() if a.managed else []}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("path", nargs="+")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    files = [os.path.join(b, n) for p in a.path for b, _, fs in (os.walk(p) if os.path.isdir(p) else [(os.path.dirname(p), [], [os.path.basename(p)])]) for n in sorted(fs) if n.lower().endswith(BINARY + ARCHIVES)]
    out, bad = [], 0
    for p in files:
        for inner, x, error in read(p):
            name = p + (f" > {inner}" if inner else "")
            if x is None:
                bad += 1
                out.append({"file": name, "error": error})
                print(f"NOT READ  {name}: {error}") if not a.json else None
                continue
            d = dict(describe(x), file=name)
            out.append(d)
            if not a.json:
                print(f"{name}: " + (f"{d['name']} {d['version']}, {d['target'] or 'target not given'}" if d["managed"] else "native program" + (" with .NET inside (single file)" if x.bundle else "")) + (", debug build" if d["debug_build"] else "") + ("" if d["strong_name"] or not d["managed"] else ", no strong name") +
                      ("" if d["signature"] else ", no signature") + (f", without {', '.join(d['missing_protection'])}" if d["missing_protection"] else ""))
                if d["look_at"]:
                    print("    look at: " + ", ".join(d["look_at"]))
                if d["native_functions"]:
                    print(f"    native: {', '.join(d['native_functions'][:12])}" + (f" and {len(d['native_functions']) - 12} more" if len(d["native_functions"]) > 12 else ""))
    if a.json:
        print(json.dumps(out, indent=1))
    else:
        print(f"{len(out)} files, {bad} not read")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
