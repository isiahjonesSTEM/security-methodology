#!/usr/bin/env python3
"""Local TLS acceptance test: does the code under test accept good certificates and refuse bad ones?

Starts five TLS servers on 127.0.0.1, one per test case, each with a certificate made for this
run. Calls the code under test once per case, each in its own process, and decides the result
from what the SERVER saw. The code under test cannot influence that side of the connection.

  python3 tls_lab.py --adapter adapter.py --target-root PATH [--out result.json]
                     [--watch relative/file.py] [--python python3] [--no-ca-env]

The adapter is a small Python file with one function, call_target(url), that makes the code
under test connect to url. See assets/adapter-template.py.

Needs Python 3.9 or later and the openssl command. Nothing leaves this machine.
Exit codes: 0 = all five cases passed, 1 = a case failed or was inconclusive, 2 = lab error.
"""
import argparse
import ast
import datetime as dt
import importlib.util
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading

CASES = [
    ("FA-01", "good", "Valid certificate from a trusted CA, correct name", "accept"),
    ("FA-02", "self_signed", "Self-signed certificate", "refuse"),
    ("FA-03", "untrusted_ca", "Certificate from a CA that is not trusted", "refuse"),
    ("FA-04", "wrong_host", "Trusted CA, certificate issued for another host name", "refuse"),
    ("FA-05", "expired", "Trusted CA, correct name, expired certificate", "refuse"),
]
CERT_WORDS = ("certificate verify failed", "certificate_verify_failed", "hostname mismatch",
              "doesn't match", "ip address mismatch", "certificate has expired")
CERT_ALERTS = ("unknown_ca", "unknown ca", "bad_certificate", "bad certificate",
               "certificate_expired", "certificate expired", "certificate_unknown",
               "certificate unknown")


def openssl(*args, cwd):
    p = subprocess.run(["openssl", *args], cwd=cwd, capture_output=True, text=True)
    if p.returncode:
        raise RuntimeError(f"openssl {args[0]} failed: {p.stderr.strip()[-400:]}")


def make_certificates(d):
    """Throwaway keys and certificates, deleted when the lab stops."""
    now = dt.datetime.now(dt.timezone.utc)
    stamp = lambda days: (now + dt.timedelta(days=days)).strftime("%Y%m%d%H%M%SZ")
    with open(os.path.join(d, "ca.cnf"), "w") as fh:
        fh.write("""[ca]
default_ca = lab
[lab]
database = index.txt
new_certs_dir = .
rand_serial = yes
default_md = sha256
policy = any
unique_subject = no
[any]
commonName = supplied
[req]
distinguished_name = dn
prompt = no
[dn]
CN = lab
[ca_ext]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[local]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
subjectAltName = DNS:localhost,IP:127.0.0.1
[other]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
subjectAltName = DNS:other-host.invalid
""")
    open(os.path.join(d, "index.txt"), "w").close()
    key = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes")
    for ca in ("ca", "rogue"):
        openssl("req", "-x509", *key, "-keyout", f"{ca}.key", "-out", f"{ca}.pem", "-days", "2",
                "-subj", f"/CN=Lab {ca} {os.path.basename(d)}", "-config", "ca.cnf",
                "-extensions", "ca_ext", cwd=d)
    openssl("req", "-x509", *key, "-keyout", "self_signed.key", "-out", "self_signed.pem",
            "-days", "2", "-subj", "/CN=localhost", "-config", "ca.cnf", "-extensions", "local", cwd=d)
    for name, ca, ext, start, end in (
            ("good", "ca", "local", -1, 1), ("untrusted_ca", "rogue", "local", -1, 1),
            ("wrong_host", "ca", "other", -1, 1), ("expired", "ca", "local", -30, -2)):
        openssl("req", "-new", *key, "-keyout", f"{name}.key", "-out", f"{name}.csr",
                "-subj", f"/CN={name}", "-config", "ca.cnf", cwd=d)
        openssl("ca", "-batch", "-notext", "-config", "ca.cnf", "-cert", f"{ca}.pem",
                "-keyfile", f"{ca}.key", "-in", f"{name}.csr", "-out", f"{name}.pem",
                "-extensions", ext, "-startdate", stamp(start), "-enddate", stamp(end), cwd=d)


class Server(threading.Thread):
    def __init__(self, d, name, body):
        super().__init__(daemon=True)
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(os.path.join(d, name + ".pem"), os.path.join(d, name + ".key"))
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port, self.body, self.events, self.busy = self.sock.getsockname()[1], body, [], 0
        self.start()

    def run(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self.busy += 1
            try:
                self.handle(conn)
            finally:
                self.busy -= 1

    def handle(self, conn):
        event = {"handshake_completed": False, "application_bytes": 0, "tls_error": None}
        self.events.append(event)
        conn.settimeout(5)
        try:
            with self.ctx.wrap_socket(conn, server_side=True) as tls:
                event["handshake_completed"] = True
                data = b""
                while b"\r\n\r\n" not in data and len(data) < 65536:
                    chunk = tls.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                    event["application_bytes"] = len(data)
                if data:
                    tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n"
                                b"Content-Length: " + str(len(self.body)).encode() + b"\r\n\r\n" + self.body)
        except (OSError, ssl.SSLError) as exc:
            event["tls_error"] = str(exc)
            conn.close()


def load_adapter(path):
    spec = importlib.util.spec_from_file_location("lab_adapter", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def response_body(adapter):
    """RESPONSE_BODY from the adapter's source. The adapter only ever runs in the child process."""
    with open(adapter, encoding="utf-8") as fh:
        for node in ast.parse(fh.read()).body:
            if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "RESPONSE_BODY":
                value = ast.literal_eval(node.value)
                return value.encode() if isinstance(value, str) else value
    return b'{"lab": "ok"}'


def clean_env(target_root, home):
    """Only what Python needs: tokens, keys and proxies in the caller's environment stay out."""
    keep = ("PATH", "LANG", "LC_ALL", "SYSTEMROOT", "PYTHONPATH", "VIRTUAL_ENV", "LD_LIBRARY_PATH")
    env = {k: v for k, v in os.environ.items() if k.upper() in keep}
    env.update(HOME=home, TMPDIR=home, NO_PROXY="*", TARGET_ROOT=target_root, PYTHONDONTWRITEBYTECODE="1",
               PYTHONPATH=os.pathsep.join([target_root] + [p for p in [env.get("PYTHONPATH")] if p]))
    return env


def loopback_only():
    """Refuse Python network connections that leave this machine. Child programs are not covered."""
    def local(host):
        return host in ("", "localhost", "::1", "0.0.0.0", None) or str(host).startswith("127.")

    def guard(event, args):
        if event in ("socket.connect", "socket.sendto") and isinstance(args[1], tuple):
            host = args[1][0]
        elif event == "socket.getaddrinfo":
            host = args[0].decode() if isinstance(args[0], bytes) else args[0]
        else:
            return
        if not local(host):
            raise PermissionError(f"test blocked: connection to {host} leaves this machine")
    sys.addaudithook(guard)


def watch_lines(watch):
    """Record which lines of one file run, in every thread."""
    lines = set()
    watched = os.path.realpath(watch) if watch else None
    known = {}

    def tracer(frame, event, arg):
        name = frame.f_code.co_filename
        if name not in known:
            known[name] = os.path.realpath(name) == watched
        if not known[name]:
            return None
        lines.add(frame.f_lineno)
        return tracer

    if watched:
        threading.settrace(tracer)
        sys.settrace(tracer)
    return lines


def child(adapter, url, watch, out):
    """Runs in its own process: call the target once and record which watched lines ran."""
    loopback_only()
    lines = watch_lines(watch)
    result = {"exception": None, "certificate_error": False}
    try:
        load_adapter(adapter).call_target(url)
    except BaseException as exc:     # the target may raise anything, including SystemExit
        chain, seen = exc, []
        while chain is not None and chain not in seen:
            seen.append(chain)
            chain = chain.__cause__ or chain.__context__
        result["exception"] = f"{type(exc).__name__}: {exc}"[:500]
        result["certificate_error"] = any(
            isinstance(e, ssl.SSLCertVerificationError) or
            any(w in str(e).lower() for w in CERT_WORDS) for e in seen)
    finally:
        sys.settrace(None)
        threading.settrace(None)
    result["executed_lines"] = sorted(lines)
    with open(out, "w") as fh:
        json.dump(result, fh)
    os._exit(0)


def judge(expect, client, events):
    accepted = any(e["application_bytes"] for e in events) or \
        (any(e["handshake_completed"] for e in events) and client["exception"] is None)
    alert = any(e["tls_error"] and any(w in e["tls_error"].lower() for w in CERT_ALERTS) for e in events)
    if accepted:
        seen = "accepted"
    elif events and (alert or client["certificate_error"]):
        seen = "refused"
    else:
        return "inconclusive", "inconclusive"   # never count an unrelated failure as a refusal
    if expect == "accept":
        ok = seen == "accepted" and client["exception"] is None
    else:
        ok = seen == "refused"
    return seen, "pass" if ok else "fail"


def run_lab(adapter, target_root, watch=None, python=sys.executable, ca_env=True, timeout=30):
    if not shutil.which("openssl"):
        raise RuntimeError("the openssl command is required")
    adapter = os.path.abspath(adapter)
    target_root = os.path.abspath(target_root)
    body = response_body(adapter)
    results = []
    with tempfile.TemporaryDirectory(prefix="tlslab") as d:
        make_certificates(d)
        env = clean_env(target_root, d)
        env["LAB_CA_FILE"] = os.path.join(d, "ca.pem")
        if ca_env:
            env.update({k: os.path.join(d, "ca.pem") for k in
                        ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE")})
        for case, name, text, expect in CASES:
            server, out = Server(d, name, body), os.path.join(d, name + ".json")
            try:
                p = subprocess.run(
                    [python, os.path.abspath(__file__), "--child", adapter, f"https://localhost:{server.port}/",
                     os.path.join(target_root, watch) if watch else "", out],
                    env=env, cwd=target_root, capture_output=True, text=True, timeout=timeout)
                note = p.stderr[-300:]
            except subprocess.TimeoutExpired:
                note = f"no answer within {timeout} s"
            for _ in range(60):         # let the server finish reading the last alert
                if not server.busy:
                    break
                threading.Event().wait(0.1)
            server.sock.close()
            if os.path.exists(out):
                client = json.load(open(out))
            else:
                client = {"exception": f"target process gave no result: {note}",
                          "certificate_error": False, "executed_lines": []}
            seen, verdict = judge(expect, client, server.events)
            results.append({"id": case, "case": name, "description": text, "expected": expect,
                            "observed": seen, "result": verdict, "client": client,
                            "server_events": server.events})
    return {"ca_trusted_by_environment": ca_env, "passed": sum(r["result"] == "pass" for r in results),
            "total": len(results), "cases": results}


def main():
    if len(sys.argv) == 6 and sys.argv[1] == "--child":
        child(*sys.argv[2:])
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--adapter", required=True)
    ap.add_argument("--target-root", required=True)
    ap.add_argument("--watch", help="record executed lines of this file, relative to the target root")
    ap.add_argument("--python", default=sys.executable, help="interpreter that has the target's packages")
    ap.add_argument("--no-ca-env", action="store_true", help="do not add the lab CA through environment variables")
    ap.add_argument("--out")
    a = ap.parse_args()
    try:
        result = run_lab(a.adapter, a.target_root, a.watch, a.python, not a.no_ca_env)
    except (RuntimeError, OSError, SyntaxError, ValueError) as exc:
        print(f"Lab error: {exc}", file=sys.stderr)
        return 2
    for r in result["cases"]:
        print(f"{r['id']} {r['result']:<13} expected {r['expected']:<7} observed {r['observed']:<13} {r['description']}")
        if r["result"] == "inconclusive":
            print(f"      client: {r['client']['exception']}")
    print(f"{result['passed']} of {result['total']} passed")
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2)
    return 0 if result["passed"] == result["total"] else 1


if __name__ == "__main__":
    sys.exit(main())
