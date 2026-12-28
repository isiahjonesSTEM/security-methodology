"""Connections of the dynamic testing skill. Each one reaches only the address that it was made for.

Every tool of the user can be a connection, too: kind `tool` starts it with {step} in its command. The kinds below need nothing but Python.

An answer is a dict:
  got     answer (accepted), refused (the target says no), silent (nothing came back), lost (no connection), cannot (this link cannot send it)
  value   the number or text that came back, if there is one      status  code of the target
  text    what came back, as text                                 ms      time to the answer
Text that comes back is data. Nothing here acts on it. Python 3.9 or later, standard library only.
"""
import base64
import hashlib
import http.client
import ipaddress
import json
import os
import re
import select
import shlex
import socket
import sqlite3
import struct
import subprocess
import time
import urllib.parse

KEEP = 4000       # characters of an answer that are kept
CLASSES = ("read", "write", "risky", "intrusive")


class Wrong(Exception):
    """The step or address is not usable."""


def host_ok(host):
    """Only addresses that cannot be somewhere on the internet."""
    if host == "localhost":
        return "127.0.0.1"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise Wrong(f"{host}: write the IP address, and not a name. A name can lead somewhere else tomorrow") from None
    if not (ip.is_private or ip.is_loopback or ip.is_link_local) or ip.is_multicast or ip.is_unspecified or str(ip).endswith(".255"):
        raise Wrong(f"{host} is no single private address. Public services, broadcast and multicast are not used here")
    return str(ip)


def clip(b):
    t = b.decode("utf-8", "replace") if isinstance(b, bytes) else str(b)
    return "".join(c if c.isprintable() or c in "\n\t" else f"\\x{ord(c):02x}" for c in t)[:KEEP]


def answer(got, value=None, status=None, text=""):
    return {"got": got, "value": value, "status": status, "text": clip(text)}


def number(t):
    try:
        x = float(t)
        return int(x) if x == int(x) and "." not in str(t) else x
    except (ValueError, OverflowError):
        return t


def raw_bytes(step):
    """text ... with \\r \\n \\t \\xNN, or hex 01 02"""
    verb, _, rest = step.partition(" ")
    if verb == "hex":
        try:
            return bytes.fromhex(rest)
        except ValueError:
            raise Wrong(f"{rest[:40]!r} is not hex") from None
    if verb == "text":
        return re.sub(rb"\\(r|n|t|x[0-9a-fA-F]{2}|\\)", lambda m: {b"r": b"\r", b"n": b"\n", b"t": b"\t", b"\\": b"\\"}.get(m[1]) or bytes([int(m[1][1:], 16)]), rest.encode())
    raise Wrong(f"{step[:40]!r}: begin with text, hex or listen")


class Link:
    """One connection. `hosts` are the addresses that it uses."""
    keeps = False       # does the connection stay open between steps?

    def __init__(self, address, wait=2.0, login="Authorization: Bearer {secret}"):
        self.address, self.wait, self.login, self.at = address, wait, login, None
        self.hosts = self.where()

    def where(self):
        return []

    def open(self):
        pass

    def close(self):
        if self.at is not None:
            try:
                self.at.close()
            except OSError:
                pass
            self.at = None

    def needs(self, step):
        """read or write. What nobody can tell is write."""
        return "write"

    def send(self, step, secret=None):
        t = time.monotonic()
        try:
            if self.keeps and self.at is None:
                self.open()
            a = self.do(step, secret)
        except (socket.timeout, TimeoutError, subprocess.TimeoutExpired):
            a = answer("silent")
            self.close()
        except (ConnectionError, http.client.HTTPException, OSError) as e:
            a = answer("lost", text=f"{type(e).__name__}: {e}")
            self.close()
        return dict(a, ms=round((time.monotonic() - t) * 1000, 1))


class Raw(Link):
    """tcp, udp and serial: bytes out, bytes in."""
    keeps = True

    def needs(self, step):
        return "read" if step.split()[0] == "listen" else "write"

    def do(self, step, secret):
        if step.split()[0] == "listen":
            data = self.receive()
        else:
            data = raw_bytes(step)
            self.out(data)
            data = self.receive()
        if data is None:
            self.close()
            return answer("lost", text="the target closed the connection")
        return answer("answer", number(clip(data).strip()), text=data) if data else answer("silent")

    def receive(self):
        got, end = b"", time.monotonic() + self.wait
        while time.monotonic() < end:
            r, _, _ = select.select([self.at], [], [], max(0, min(end - time.monotonic(), 0.05 if got else self.wait)))
            if not r:
                if got:
                    break
                continue
            x = self.take()
            if not x:
                return got or None
            got += x
            if len(got) > 1 << 20:
                break
        return got


class Tcp(Raw):
    def where(self):
        h, _, p = self.address.rpartition(":")
        if not p.isdigit():
            raise Wrong(f"{self.address}: write IP:PORT")
        self.to = (host_ok(h.strip("[]")), int(p))
        return [self.to[0]]

    def open(self):
        self.at = socket.create_connection(self.to, timeout=self.wait)

    def out(self, data):
        self.at.sendall(data)

    def take(self):
        return self.at.recv(65536)


class Udp(Tcp):
    def open(self):
        self.at = socket.socket(socket.AF_INET6 if ":" in self.to[0] else socket.AF_INET, socket.SOCK_DGRAM)
        self.at.connect(self.to)

    def out(self, data):
        self.at.send(data)


class Serial(Raw):
    """/dev/ttyUSB0 19200 8E1. Linux and macOS."""

    def where(self):
        x = self.address.split()
        if len(x) != 3 or not x[1].isdigit() or not re.fullmatch(r"[78][NEO][12]", x[2].upper()):
            raise Wrong(f"{self.address}: write PORT SPEED FORMAT, such as /dev/ttyUSB0 19200 8E1")
        self.port, self.speed, self.form = x[0], int(x[1]), x[2].upper()
        return []

    def open(self):
        try:
            import termios
        except ImportError:
            raise Wrong("serial ports work on Linux and macOS. On Windows, use a tool of your own with kind tool") from None
        speed = getattr(termios, f"B{self.speed}", None)
        if speed is None:
            raise Wrong(f"{self.speed} is not a speed of this computer")
        fd = os.open(self.port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        c = termios.CLOCAL | termios.CREAD | (termios.CS7 if self.form[0] == "7" else termios.CS8) | (termios.PARENB if self.form[1] != "N" else 0) | (termios.PARODD if self.form[1] == "O" else 0) | (termios.CSTOPB if self.form[2] == "2" else 0)
        cc = termios.tcgetattr(fd)[6]
        cc[termios.VMIN], cc[termios.VTIME] = 0, 0
        try:
            termios.tcsetattr(fd, termios.TCSANOW, [0, 0, c, 0, speed, speed, cc])
        except termios.error as e:
            os.close(fd)
            raise Wrong(f"{self.port} does not take {self.speed} {self.form}: {e}") from None
        self.at = os.fdopen(fd, "r+b", buffering=0)

    def out(self, data):
        self.at.write(data)

    def take(self):
        return self.at.read(4096)


class Web(Link):
    """GET /path, or POST /path BODY. An address in an answer is never followed."""
    keeps = False

    def where(self):
        u = urllib.parse.urlsplit(self.address)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise Wrong(f"{self.address}: write http://IP:PORT")
        self.u = u
        return [host_ok(u.hostname)]

    def needs(self, step):
        return "read" if step.split()[0].upper() in ("GET", "HEAD", "OPTIONS") else "write"

    def ask(self, method, path, body=None, head=None):
        if self.u.scheme == "https":
            import ssl
            c = ssl.create_default_context()
            c.check_hostname, c.verify_mode = False, ssl.CERT_NONE      # lab devices sign for themselves. The address is checked instead
            con = http.client.HTTPSConnection(self.hosts[0], self.u.port, timeout=self.wait, context=c)
        else:
            con = http.client.HTTPConnection(self.hosts[0], self.u.port, timeout=self.wait)
        try:
            con.request(method, self.u.path.rstrip("/") + path, body, head or {})
            r = con.getresponse()
            return r.status, r.read(1 << 20), r
        finally:
            con.close()

    def heads(self, secret):
        if not secret:
            return {}
        k, _, x = self.login.partition(":")
        return {k.strip(): x.strip().replace("{secret}", secret)}

    def do(self, step, secret):
        x = step.split(" ", 2)
        if len(x) < 2 or not re.fullmatch(r"[A-Z]{3,10}", x[0].upper()) or not x[1].startswith("/"):
            raise Wrong(f"{step[:60]!r}: write GET /path or POST /path BODY")
        body, h = x[2].encode() if len(x) > 2 else None, self.heads(secret)
        if body is not None:
            h["Content-Type"] = "application/json" if body.lstrip()[:1] in (b"{", b"[") else "text/plain"
        path = urllib.parse.quote(x[1], safe="/?&=%:,;+@!$'()*~.-_")
        s, data, _ = self.ask(x[0].upper(), path, body, h)
        t, v = data.decode("utf-8", "replace"), None
        try:
            v = json.loads(t)
        except ValueError:
            v = number(t.strip()) if t.strip() else None
        return answer("answer" if s < 400 else "refused", v, s, t)


class WebSocket(Raw):
    def where(self):
        u = urllib.parse.urlsplit(self.address)
        if u.scheme != "ws" or not u.hostname:
            raise Wrong(f"{self.address}: write ws://IP:PORT/path")
        self.u, self.rest = u, b""
        return [host_ok(u.hostname)]

    def open(self):
        self.at, self.rest = socket.create_connection((self.hosts[0], self.u.port or 80), timeout=self.wait), b""
        key = base64.b64encode(os.urandom(16)).decode()
        self.at.sendall(f"GET {self.u.path or '/'} HTTP/1.1\r\nHost: {self.u.netloc}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode())
        got = b""
        while b"\r\n\r\n" not in got:
            x = self.at.recv(4096)
            if not x:
                raise ConnectionError("closed during the handshake")
            got += x
        head, _, self.rest = got.partition(b"\r\n\r\n")
        if b" 101 " not in head.split(b"\r\n")[0] or base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()) not in head:
            raise ConnectionError("the target does not speak WebSocket here")

    def out(self, data):
        mask, n = os.urandom(4), len(data)
        size = bytes([0x80 | n]) if n < 126 else b"\xfe" + struct.pack(">H", n) if n < 65536 else b"\xff" + struct.pack(">Q", n)
        self.at.sendall(b"\x81" + size + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def receive(self):
        self.at.settimeout(self.wait)

        def need(n):
            while len(self.rest) < n:
                x = self.at.recv(65536)
                if not x:
                    raise ConnectionError("closed")
                self.rest += x
            out, self.rest = self.rest[:n], self.rest[n:]
            return out
        while True:
            a, b = need(2)
            n = b & 127
            n = struct.unpack(">H", need(2))[0] if n == 126 else struct.unpack(">Q", need(8))[0] if n == 127 else n
            data = need(min(n, 1 << 20))
            if a & 15 == 8:
                return None
            if a & 15 in (0, 1, 2):
                return data


# ---------- Modbus
READS, WRITES = {"coil": 1, "discrete": 2, "holding": 3, "input": 4}, {"coil": (5, 15), "holding": (6, 16)}
SAYS = {1: "illegal function", 2: "illegal address", 3: "illegal value", 4: "device failure", 5: "acknowledge", 6: "busy", 8: "parity error", 10: "gateway path", 11: "gateway target"}


def crc(b):
    c = 0xFFFF
    for x in b:
        c ^= x
        for _ in range(8):
            c = c >> 1 ^ (0xA001 if c & 1 else 0)
    return struct.pack("<H", c)


def words_of(x, form):
    """One number as registers."""
    if form == "float":
        return list(struct.unpack(">HH", struct.pack(">f", float(x))))
    if form == "swapped":
        return list(struct.unpack(">HH", struct.pack(">f", float(x))))[::-1]
    n = int(str(x), 0)
    if not -32768 <= n <= 65535:
        raise Wrong(f"{x} does not fit into a register")
    return [n & 0xFFFF]


def pdu(step):
    """(request, how to read the answer) for: read holding 10 [count] [as signed|float|swapped] | write holding 10 VALUE [VALUE] [as float] | write coil 3 on | raw HEX"""
    x, form = step.split(), ""
    if len(x) > 2 and x[-2] == "as":
        form, x = x[-1], x[:-2]
        if form not in ("signed", "float", "swapped"):
            raise Wrong(f"as {form}: write signed, float or swapped")
    try:
        if x[0] == "raw":
            return bytes.fromhex("".join(x[1:])), None
        kind, at = x[1], int(x[2], 0)
        if x[0] == "read":
            n = int(x[3]) if len(x) > 3 else 2 if form in ("float", "swapped") else 1
            return struct.pack(">BHH", READS[kind], at, n), (kind, n, form)
        if x[0] == "write" and kind == "coil":
            v = [{"on": 1, "1": 1, "true": 1, "off": 0, "0": 0, "false": 0}[y.lower()] for y in x[3:]]
            if len(v) == 1:
                return struct.pack(">BHH", 5, at, 0xFF00 * v[0]), None
            bits = sum(b << i for i, b in enumerate(v))
            return struct.pack(">BHHB", 15, at, len(v), (len(v) + 7) // 8) + bits.to_bytes((len(v) + 7) // 8, "little"), None
        if x[0] == "write" and kind == "holding" and len(x) > 3:
            v = [w for y in x[3:] for w in words_of(y, form)]
            return (struct.pack(">BHH", 6, at, v[0]) if len(v) == 1 else struct.pack(">BHHB", 16, at, len(v), 2 * len(v)) + struct.pack(f">{len(v)}H", *v)), None
    except (KeyError, IndexError, ValueError, struct.error, OverflowError):
        pass
    raise Wrong(f"{step[:60]!r}: write read holding 10 2, write holding 10 55, write coil 3 on, or raw HEX")


def reading(kind, n, form, data):
    if kind in ("coil", "discrete"):
        v = [data[i // 8] >> i % 8 & 1 for i in range(n)]
    elif form in ("float", "swapped"):
        w = struct.unpack(f">{n}H", data[:2 * n])
        v = [round(struct.unpack(">f", struct.pack(">HH", *(w[i:i + 2] if form == "float" else w[i:i + 2][::-1])))[0], 6) for i in range(0, n - 1, 2)]
    else:
        v = list(struct.unpack(f">{n}{'h' if form == 'signed' else 'H'}", data[:2 * n]))
    return v[0] if len(v) == 1 else v


class Modbus(Tcp):
    """192.0.2.10:502 unit=1"""

    def where(self):
        a, _, u = self.address.partition(" unit=")
        self.unit, self.n = int(u or 1), 0
        if not 1 <= self.unit <= 255:
            raise Wrong("unit 0 speaks to all devices at once. Name one")
        full, self.address = self.address, a.strip()
        out = super().where()
        self.address = full
        return out

    def needs(self, step):
        return "read" if step.split()[0] == "read" else "write"

    def ask(self, p):
        self.n = self.n % 65535 + 1
        self.at.settimeout(self.wait)
        self.at.sendall(struct.pack(">HHHB", self.n, 0, len(p) + 1, self.unit) + p)
        while True:
            head = self.exact(7)
            tid, _, n, _ = struct.unpack(">HHHB", head)
            body = self.exact(n - 1)
            if tid == self.n:       # an answer that came too late belongs to an older step
                return body

    def exact(self, n):
        got = b""
        while len(got) < n:
            x = self.at.recv(n - len(got))
            if not x:
                raise ConnectionError("the target closed the connection")
            got += x
        return got

    def do(self, step, secret):
        p, how = pdu(step)
        r = self.ask(p)
        if not r:
            return answer("silent")
        if r[0] & 0x80:
            c = r[1] if len(r) > 1 else 0
            return answer("refused", None, c, f"exception {c}: {SAYS.get(c, 'unknown')}")
        if how:
            if len(r) < 2 + r[1] or r[1] < (2 * how[1] if how[0] in ("holding", "input") else (how[1] + 7) // 8):
                return answer("answer", None, 0, f"the answer is too short: {r.hex()}")
            v = reading(*how, r[2:])
            return answer("answer", v, 0, str(v))
        return answer("answer", None, 0, r.hex())


class ModbusSerial(Modbus, Serial):
    """/dev/ttyUSB0 19200 8E1 unit=1"""

    def where(self):
        full = self.address
        a, _, u = full.partition(" unit=")
        self.unit, self.address = int(u or 1), a.strip()
        if not 1 <= self.unit <= 247:
            raise Wrong("unit 0 speaks to all devices at once. Name one from 1 to 247")
        Serial.where(self)
        self.address = full
        return []

    open, take = Serial.open, Serial.take

    def ask(self, p):
        while select.select([self.at], [], [], 0)[0] and self.at.read(4096):
            pass        # what is left of an older answer
        f = bytes([self.unit]) + p
        self.at.write(f + crc(f))
        got = Raw.receive(self) or b""
        if not got:
            raise socket.timeout()
        if len(got) < 4 or crc(got[:-2]) != got[-2:] or got[0] != self.unit:
            raise ConnectionError(f"damaged answer: {got.hex()[:80]}")
        return got[1:-2]


# ---------- data, programs, tools
class Sqlite(Link):
    """A file, best a copy. One statement for each step."""

    def where(self):
        self.path = os.path.abspath(self.address)
        return []

    def needs(self, step):
        return "read" if re.match(r"(?i)\s*(select|explain)\b", step) else "write"

    def do(self, step, secret):
        if not os.path.isfile(self.path):
            return answer("lost", text="there is no such file")
        db = sqlite3.connect(f"file:{urllib.parse.quote(self.path)}?mode={'ro' if self.needs(step) == 'read' else 'rw'}", uri=True, timeout=self.wait)
        try:
            rows = db.execute(step).fetchmany(200)
            db.commit()
            return answer("answer", rows[0][0] if len(rows) == 1 and len(rows[0]) == 1 else [list(r) for r in rows], text=json.dumps(rows, default=str))
        except sqlite3.Error as e:
            return answer("refused", text=f"{type(e).__name__}: {e}")
        finally:
            db.close()


class File(Link):
    """read, write TEXT, append TEXT, cut BYTES"""

    def where(self):
        self.path = os.path.abspath(self.address)
        return []

    def needs(self, step):
        return "read" if step.split()[0] == "read" else "write"

    def do(self, step, secret):
        verb, _, rest = step.partition(" ")
        if not os.path.isfile(self.path):
            return answer("lost", text="there is no such file")
        if verb == "read":
            with open(self.path, "rb") as fh:
                t = clip(fh.read(1 << 20))
            return answer("answer", number(t.strip()), text=t)
        if verb in ("write", "append"):
            with open(self.path, "wb" if verb == "write" else "ab") as fh:
                fh.write(raw_bytes("text " + rest))
        elif verb == "cut" and rest.isdigit():
            with open(self.path, "r+b") as fh:
                fh.truncate(int(rest))
        else:
            raise Wrong(f"{step[:40]!r}: write read, write TEXT, append TEXT or cut BYTES")
        return answer("answer")


class Tool(Link):
    """Any program or test tool of the user. {step} in its command becomes the step, as one argument; without it, the step goes to standard input.

    Exit code 0 = accepted, 1 = the target refused it, anything else = lost. If the last line is JSON with "got", that counts instead."""

    def where(self):
        try:
            self.argv = shlex.split(self.address)
        except ValueError as e:
            raise Wrong(f"{self.address}: {e}") from None
        if not self.argv:
            raise Wrong("write the command")
        return [host_ok(x) for x in re.findall(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])", self.address)]

    def do(self, step, secret):
        if any("{step}" in x for x in self.argv):
            argv, given = [x.replace("{step}", step) for x in self.argv], None
        else:
            argv, given = self.argv, step.encode() + b"\n"
        env = {k: v for k, v in os.environ.items() if not k.startswith("DYN_SECRET_")}
        if secret:
            env["DYN_SECRET"] = secret
        try:
            r = subprocess.run(argv, input=given, capture_output=True, timeout=self.wait, env=env)
        except FileNotFoundError as e:
            raise Wrong(f"{argv[0]} is not on this computer: {e}") from None
        out = r.stdout.decode("utf-8", "replace").strip()
        last = out.splitlines()[-1] if out else ""
        if last.startswith("{"):
            try:
                x = json.loads(last)
                if x.get("got") in ("answer", "refused", "silent", "lost", "cannot"):
                    return answer(x["got"], x.get("value"), x.get("status"), x.get("text", out))
            except ValueError:
                pass
        return answer({0: "answer", 1: "refused"}.get(r.returncode, "lost"), number(last), r.returncode, out or r.stderr)


class ToolServer(Link):
    """A tool server for AI agents (MCP), over http://IP:PORT/path or a command. Steps: list, or call NAME {json}"""
    keeps = True

    def where(self):
        self.web = Web(self.address, self.wait) if self.address.startswith("http") else None
        self.n, self.sid = 0, None
        return self.web.hosts if self.web else [host_ok(x) for x in re.findall(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])", self.address)]

    def needs(self, step):
        return "read" if step.split()[0] == "list" else "write"

    def open(self):
        self.at = self.web or subprocess.Popen(shlex.split(self.address), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.say("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "dynamic-testing", "version": "1.0.0"}})
        self.say("notifications/initialized", None)

    def close(self):
        if self.at is not None and not self.web:
            self.at.kill()
            self.at.wait()
        self.at = None

    def say(self, method, params, secret=None):
        self.n += 1
        ask = {"jsonrpc": "2.0", "method": method, **({"params": params} if params is not None else {}), **({} if method.startswith("notifications") else {"id": self.n})}
        if self.web:
            h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream", **self.web.heads(secret), **({"Mcp-Session-Id": self.sid} if self.sid else {})}
            s, data, r = self.web.ask("POST", "", json.dumps(ask), h)
            self.sid = r.getheader("Mcp-Session-Id") or self.sid
            if s >= 400:
                return {"error": {"code": s, "message": clip(data)}}
            t = data.decode("utf-8", "replace")
            lines = [x[5:] for x in t.splitlines() if x.startswith("data:")] or ([t] if t.strip() else [])
        else:
            self.at.stdin.write(json.dumps(ask).encode() + b"\n")
            self.at.stdin.flush()
            lines = []
        if "id" not in ask:
            return {}
        end = time.monotonic() + self.wait
        while True:
            if not self.web:
                if not select.select([self.at.stdout], [], [], max(0, end - time.monotonic()))[0]:
                    raise socket.timeout()
                line = self.at.stdout.readline()
                if not line:
                    raise ConnectionError("the tool server ended")
                lines = [line.decode("utf-8", "replace")]
            for x in lines:
                try:
                    d = json.loads(x)
                except ValueError:
                    continue
                if d.get("id") == self.n:
                    return d
            if self.web or time.monotonic() > end:
                raise socket.timeout()

    def do(self, step, secret):
        verb, _, rest = step.partition(" ")
        if verb == "list":
            d = self.say("tools/list", {}, secret)
        elif verb == "call":
            name, _, args = rest.partition(" ")
            try:
                d = self.say("tools/call", {"name": name, "arguments": json.loads(args or "{}")}, secret)
            except json.JSONDecodeError:
                raise Wrong(f"{args[:40]!r} is not JSON") from None
        else:
            raise Wrong(f"{step[:40]!r}: write list, or call NAME {{json}}")
        if "error" in d:
            return answer("refused", None, d["error"].get("code"), str(d["error"].get("message", "")))
        r = d.get("result", {})
        if verb == "list":
            names = [t.get("name") for t in r.get("tools", [])]
            return answer("answer", names, text=json.dumps(r))
        t = "\n".join(c.get("text", "") for c in r.get("content", []) if isinstance(c, dict))
        return answer("refused" if r.get("isError") else "answer", number(t.strip()), text=t)


KINDS = {"tcp": Tcp, "udp": Udp, "serial": Serial, "http": Web, "websocket": WebSocket, "modbus-tcp": Modbus, "modbus-rtu": ModbusSerial, "sqlite": Sqlite, "file": File, "tool": Tool, "tool-server": ToolServer}


def make(kind, address, wait=2.0, login=""):
    if kind not in KINDS:
        raise Wrong(f"{kind}: kinds are {', '.join(KINDS)}, and person")
    return KINDS[kind](address, wait, login or "Authorization: Bearer {secret}")
