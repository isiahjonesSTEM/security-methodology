"""Reads compiled Windows files without starting them: what they are, what they need, how they are protected, and texts inside. Python standard library only."""
import re
import struct


class NotWindows(ValueError):
    """Not a Windows program."""


class Pe:
    def __init__(self, data):
        if data[:2] != b"MZ" or len(data) < 256:
            raise NotWindows("not a Windows program")
        at = struct.unpack_from("<I", data, 60)[0]
        if data[at:at + 4] != b"PE\0\0":
            if data[at:at + 2] == b"NE":
                self.bits, self.imports, self.flags, self.signed, self.net, self.data, self.dll = 16, [], 0, False, False, data, False
                return
            raise NotWindows("not a Windows program")
        self.data = data
        count, opt = struct.unpack_from("<H", data, at + 6)[0], struct.unpack_from("<H", data, at + 20)[0]
        self.dll = bool(struct.unpack_from("<H", data, at + 22)[0] & 0x2000)
        o = at + 24
        self.bits = 64 if struct.unpack_from("<H", data, o)[0] == 0x20B else 32
        self.flags = struct.unpack_from("<H", data, o + 70)[0]
        dirs = o + (112 if self.bits == 64 else 96)

        def entry(k):
            return struct.unpack_from("<II", data, dirs + 8 * k) if dirs + 8 * k + 8 <= len(data) and dirs + 8 * k < o + opt else (0, 0)
        self.sections = [struct.unpack_from("<IIII", data, o + opt + 40 * k + 8) for k in range(count) if o + opt + 40 * k + 40 <= len(data)]
        self.signed, self.net = entry(4)[1] > 0, entry(14)[1] > 0
        self.imports = []
        pos = self.offset(entry(1)[0]) if entry(1)[1] else None
        while pos is not None and pos + 20 <= len(data) and len(self.imports) < 500:
            name = struct.unpack_from("<I", data, pos + 12)[0]
            if not name:
                break
            q = self.offset(name)
            if q is not None:
                self.imports.append(data[q:data.find(b"\0", q, q + 200)].decode("latin-1").lower())
            pos += 20

    def offset(self, rva):
        for size, start, raw, where in self.sections:
            if start <= rva < start + max(size, raw):
                return where + rva - start
        return None

    @property
    def basic(self):
        """Which Visual Basic made this file, as the name of its runtime."""
        for name in self.imports:
            if re.match(r"(msvbvm[56]0|vb40032|vb40016|vbrun\d00|vb5\w*)\.dll", name):
                return name[:-4].upper()
        if self.net and b"Microsoft.VisualBasic\0" in self.data:
            return "Visual Basic .NET"
        m = re.search(rb"(?i)(MSVBVM[56]0|VB40032|VB40016|VBRUN\d00)\.DLL", self.data)
        return m[1].decode().upper() if m else ""

    def texts(self):
        """Readable texts, in both forms that Windows programs use."""
        for m in re.finditer(rb"(?:[\x20-\x7e]\0){8,}", self.data):
            yield m[0].decode("utf-16-le")
        for m in re.finditer(rb"[\x20-\x7e]{8,}", self.data):
            yield m[0].decode("latin-1")
