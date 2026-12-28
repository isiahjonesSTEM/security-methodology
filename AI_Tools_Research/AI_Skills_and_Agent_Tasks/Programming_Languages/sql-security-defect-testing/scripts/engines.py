"""Talks to databases: private copies that live only for one test, and servers that a person approved.

Private copies: SQLite and DuckDB inside of Python; PostgreSQL, MariaDB or MySQL and Firebird as a process of their own in a temporary folder, without a network.
Approved servers: the command line tool that the maker ships (psql, mysql, mariadb, sqlcmd, sqlplus, isql-fb, isql, db2, hdbsql, dbisql, snowsql, sqlite3), or
any driver for Python that is installed there (pyodbc reaches every database that has an ODBC driver).

A session stays open and takes one statement after the other, so two sessions can be led in turns. Passwords come from the environment or
from the tool's own store. They are never written to a file, a record or a message."""
import csv
import importlib
import io
import os
import queue
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time


class DatabaseError(Exception):
    """The database refused the statement. That can be the right answer."""


class Late(Exception):
    """No answer in time."""


class Missing(Exception):
    """The database or its tool is not on this computer."""


NULL = "\u2400"


def rows_of(text, sep="\t"):
    return [[None if x == NULL else x for x in r] for r in csv.reader(io.StringIO(text), delimiter=sep, quoting=csv.QUOTE_NONE) if r] if text.strip("\r\n") else []


# ---------- sessions
class Session:
    """One connection. run(statement) gives the rows, or raises DatabaseError or Late."""
    name = "session"

    def close(self):
        pass


class Inside(Session):
    """A driver inside of Python. Its own thread, so that a statement that waits can be left alone."""
    def __init__(self, connect, dialect, interrupt=None):
        self.dialect, self.todo, self.done = dialect, queue.Queue(), queue.Queue()
        self.interrupt, self.db, self.waiting = interrupt, None, False
        self.thread = threading.Thread(target=self.loop, args=(connect,), daemon=True)
        self.thread.start()
        ok, got = self.done.get(timeout=30)
        if not ok:
            raise got

    def loop(self, connect):
        try:
            self.db = connect()
            self.done.put((True, None))
        except Exception as exc:                # a driver has its own kinds of errors
            self.done.put((False, DatabaseError(clean(exc))))
            return
        while True:
            job = self.todo.get()
            if job is None:
                try:
                    self.db.close()
                except Exception:
                    pass
                return
            try:
                cur = self.db.cursor()
                cur.execute(job)
                rows = [list(r) for r in cur.fetchmany(5000)] if cur.description else []
                if not cur.description and getattr(cur, "rowcount", -1) is not None:
                    self.changed = cur.rowcount
                self.done.put((True, rows))
            except Exception as exc:
                self.done.put((False, DatabaseError(clean(exc))))

    def send(self, statement):
        self.todo.put(statement)
        self.waiting = True

    def answer(self, seconds):
        try:
            ok, got = self.done.get(timeout=seconds)
        except queue.Empty:
            raise Late(f"no answer in {seconds:g} seconds") from None
        self.waiting = False
        if not ok:
            raise got
        return got

    def run(self, statement, seconds=10):
        if self.waiting:
            try:
                self.answer(0.05)
            except DatabaseError:
                pass
        self.send(statement)
        return self.answer(seconds)

    def close(self):
        if self.interrupt and self.db:
            try:
                self.interrupt(self.db)
            except Exception:
                pass
        self.todo.put(None)
        self.thread.join(3)


def clean(exc):
    """The message, in one line, without what stands behind the word password."""
    return re.sub(r"(?i)(password|pwd)\s*[=:]\s*\S+", r"\1=<hidden>", " ".join(str(exc).split()))[:500]


class Tool(Session):
    """A command line tool of the database that stays open. mark(word) is a statement that prints the word, so that the end of an answer is seen."""
    def __init__(self, command, dialect, env=None, start=(), wrap=None, mark=None, error=None, parse=None, cwd=None):
        self.dialect, self.wrap, self.mark, self.error, self.parse, self.waiting = dialect, wrap or (lambda s: s.rstrip().rstrip(";") + ";\n"), mark, error, parse or rows_of, None
        if not shutil.which(command[0]) and not os.path.exists(command[0]):
            raise Missing(f"{command[0]} is not installed")
        self.p = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, text=True, encoding="utf-8", errors="replace", bufsize=1, cwd=cwd)
        self.lines = queue.Queue()
        threading.Thread(target=self.read, daemon=True).start()
        for s in start:
            self.write(s)
        self.run_raw("", 30)

    def read(self):
        for x in self.p.stdout:
            self.lines.put(x)
        self.lines.put(None)

    def write(self, text):
        try:
            self.p.stdin.write(text)
            self.p.stdin.flush()
        except (BrokenPipeError, OSError):
            raise DatabaseError("the connection is closed") from None

    def run_raw(self, text, seconds):
        self.send_raw(text)
        return self.collect(seconds)

    def send_raw(self, text):
        self.waiting = "END" + secrets.token_hex(6)
        self.write(text + self.mark(self.waiting))

    def collect(self, seconds):
        out, end = [], time.monotonic() + seconds
        while True:
            try:
                x = self.lines.get(timeout=max(0.01, end - time.monotonic()))
            except queue.Empty:
                raise Late(f"no answer in {seconds:g} seconds") from None
            if x is None:
                raise DatabaseError("the connection was closed: " + clean(" ".join(out[-5:])))
            if self.waiting in x and not re.search(r"(?i)\bselect\b|\\echo|prompt|print", x):
                self.waiting = None
                return "".join(out)
            out.append(x)

    def send(self, statement):
        self.send_raw(self.wrap(statement))

    def answer(self, seconds):
        text = self.collect(seconds)
        m = self.error.search(text)
        if m:
            raise DatabaseError(clean(text[m.start():]))
        return self.parse(text)

    def run(self, statement, seconds=10):
        if self.waiting:
            try:
                self.collect(0.05)
            except DatabaseError:
                pass
        self.send(statement)
        return self.answer(seconds)

    def close(self):
        try:
            self.p.stdin.close()
            self.p.wait(2)
        except (OSError, subprocess.TimeoutExpired):
            self.p.kill()
            self.p.wait()


def firebird_rows(text):
    """isql with SET LIST ON: NAME   value, and an empty line after each row."""
    out, row = [], []
    for x in text.splitlines():
        m = re.match(r"([A-Z_][\w$]*)\s+(.*)$", x)
        if m:
            row.append(None if m[2].strip() == "<null>" else m[2].strip())
        elif not x.strip() and row:
            out.append(row)
            row = []
    return out + ([row] if row else [])


def bar_rows(text):
    """Rows of sqlcmd and sqlplus with a separator, without heads and counts."""
    keep = [x for x in text.splitlines() if x.strip() and not re.match(r"\s*\(\d+ rows? affected\)|\s*[-]+(?:\x1f[-]+)*\s*$|\s*PL/SQL procedure|\s*\d+ rows? |Table|Commit complete|Rollback complete", x)]
    return [[None if c.strip() == "NULL" else c.strip() for c in x.split("\x1f")] for x in keep]


def psql(args, env=None, tool="psql"):
    return Tool([tool, "-X", "-q", "-A", "-t", "-F", "\t", "-P", f"null={NULL}", "-v", "ON_ERROR_STOP=0", "-v", "VERBOSITY=terse", *args], "postgres", env=env, mark=lambda w: f"\n\\echo {w}\n", error=re.compile(r"(?m)^(?:psql:.*?: )?(?:ERROR|FATAL|PANIC):"))


def mysql(args, env=None, tool=None):
    tool = tool or shutil.which("mariadb") or shutil.which("mysql") or "mysql"
    return Tool([tool, "--batch", "--raw", "--skip-column-names", "--force", "--unbuffered", *args], "mysql", env=env, wrap=lambda s: "DELIMITER $$$\n" + s.rstrip().rstrip(";") + "\n$$$\nDELIMITER ;\n",
                mark=lambda w: f"SELECT '{w}';\n", error=re.compile(r"(?m)^ERROR \d+"), parse=lambda t: [[None if c == "NULL" else c for c in r] for r in rows_of(t)])


def isql_fb(args, env=None, tool=None):
    tool = tool or shutil.which("isql-fb") or "isql"
    return Tool([tool, "-q", *args], "firebird", env=env, start=("SET LIST ON;\nSET TERM ^^^ ;\n",), wrap=lambda s: s.rstrip().rstrip(";") + "\n^^^\n", mark=lambda w: f"SET HEADING OFF^^^\nSELECT '{w}' FROM RDB$DATABASE^^^\n",
                error=re.compile(r"(?m)^(?:Statement failed|Dynamic SQL Error|Use CONNECT|SQL error)"), parse=firebird_rows)


def sqlcmd(args, env=None, tool=None):
    return Tool([tool or "sqlcmd", "-b", "-W", "-s", "\x1f", "-y", "0", *args] if False else [tool or "sqlcmd", "-W", "-s", "\x1f", *args], "tsql", env=env, wrap=lambda s: s.rstrip() + "\nGO\n", mark=lambda w: f"PRINT '{w}'\nGO\n", error=re.compile(r"(?m)^(?:\d+> )*(?:Msg \d+|Sqlcmd: Error|HResult)"), parse=lambda t: bar_rows(re.sub(r"(?m)^(?:\d+> )+", "", t))[1:])


def sqlplus(args, env=None, tool=None):
    return Tool([tool or "sqlplus", "-S", "-L", *args], "oracle", env=env, start=("SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 32000 TRIMSPOOL ON TAB OFF COLSEP '\x1f' SQLBLANKLINES ON DEFINE OFF\n",),
                wrap=lambda s: s.rstrip().rstrip(";") + (";\n/\n" if re.match(r"(?is)\s*(?:declare|begin|create\s+(?:or\s+replace\s+)?(?:editionable\s+)?(?:procedure|function|trigger|package|type))\b", s) else ";\n"), mark=lambda w: f"PROMPT {w}\n", error=re.compile(r"(?m)^(?:ORA-|SP2-|PLS-|Warning: .* created with compilation errors)"), parse=bar_rows)


def python_driver(module, words, dialect):
    """Any driver with the usual Python interface: pyodbc, oracledb, psycopg, ibm_db_dbi, hdbcli.dbapi, snowflake.connector, teradatasql ..."""
    try:
        m = importlib.import_module(module)
    except ImportError as exc:
        raise Missing(f"the Python module {module} is not installed: {exc}") from None
    def connect():
        db = m.connect(words) if isinstance(words, str) else m.connect(**words)
        try:
            db.autocommit = True            # the test itself says BEGIN and ROLLBACK
        except Exception:
            pass
        return db
    return Inside(connect, dialect, lambda db: getattr(db, "cancel", lambda: None)())


# ---------- private copies
class Copy:
    """A database of our own in a temporary folder. It is removed at the end."""
    dialect = "sqlite"
    label = "SQLite"

    def __init__(self):
        self.dir, self.sessions = tempfile.mkdtemp(prefix="sqlproof"), []
        try:
            self.start()
        except BaseException:
            self.stop()
            raise

    def start(self):
        pass

    def connect(self):
        path = os.path.join(self.dir, "copy.db")
        return Inside(lambda: sqlite3.connect(path, isolation_level=None, timeout=1.0, check_same_thread=False), "sqlite", lambda db: db.interrupt())

    def session(self):
        s = self.connect()
        self.sessions.append(s)
        return s

    def version(self):
        return sqlite3.sqlite_version

    def stop(self):
        for s in self.sessions:
            try:
                s.close()
            except Exception:
                pass
        shutil.rmtree(self.dir, ignore_errors=True)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.stop()


class DuckCopy(Copy):
    dialect, label = "embedded", "DuckDB"

    def start(self):
        try:
            self.duck = importlib.import_module("duckdb")
        except ImportError:
            raise Missing("the Python module duckdb is not installed") from None
        self.main = self.duck.connect(os.path.join(self.dir, "copy.duckdb"), config={"enable_external_access": "false"})

    def connect(self):
        return Inside(lambda: self.main.cursor(), "embedded", lambda db: db.interrupt())

    def version(self):
        return self.duck.__version__


def plain_user():
    """Servers refuse to run as root, so another account of this computer takes over."""
    if os.name == "nt" or os.geteuid() != 0:
        return {}
    import pwd
    for name in ("postgres", "nobody"):
        try:
            u = pwd.getpwnam(name)
            return {"user": u.pw_uid, "group": u.pw_gid, "extra_groups": []}
        except KeyError:
            continue
    return {}


def find_tool(*names):
    for n in names:
        got = shutil.which(n)
        if got:
            return got
        for base in ("/usr/lib/postgresql", "/usr/pgsql", "/opt/homebrew/opt", "/usr/local/opt", "/Applications/Postgres.app/Contents/Versions"):
            if os.path.isdir(base):
                for v in sorted(os.listdir(base), key=lambda x: [int(y) for y in re.findall(r"\d+", x)] or [0], reverse=True):
                    p = os.path.join(base, v, "bin", n)
                    if os.path.exists(p):
                        return p
        for base in ("/usr/sbin", "/usr/libexec", "/usr/local/sbin"):
            if os.path.exists(os.path.join(base, n)):
                return os.path.join(base, n)
    return None


class PostgresCopy(Copy):
    dialect, label = "postgres", "PostgreSQL"

    def start(self):
        initdb, self.ctl = find_tool("initdb"), find_tool("pg_ctl")
        self.psql = shutil.which("psql") or find_tool("psql")
        if not initdb or not self.ctl or not self.psql:
            raise Missing("PostgreSQL (initdb, pg_ctl, psql) is not installed")
        self.who = plain_user()
        if self.who:
            os.chown(self.dir, self.who["user"], self.who["group"])
        self.data, self.env = os.path.join(self.dir, "data"), {**{k: v for k, v in os.environ.items() if not k.startswith("PG")}, "LC_ALL": "C", "HOME": self.dir}
        self.call([initdb, "-D", self.data, "-U", "owner", "-A", "trust", "-E", "UTF8", "--no-sync", "--locale=C"])
        self.call([self.ctl, "-D", self.data, "-w", "-l", os.path.join(self.dir, "log"), "-o", f"-c listen_addresses='' -c unix_socket_directories='{self.dir}' -c fsync=off -c max_connections=30", "start"])
        self.running = True

    def call(self, cmd):
        p = subprocess.run(cmd, capture_output=True, text=True, env=self.env, cwd=self.dir, timeout=120, **self.who)
        if p.returncode:
            raise Missing("the private PostgreSQL did not start: " + clean(p.stderr[-400:]))

    def connect(self):
        return psql(["-h", self.dir, "-U", "owner", "-d", "postgres"], env=self.env, tool=self.psql)

    def version(self):
        return subprocess.run([find_tool("postgres") or "postgres", "--version"], capture_output=True, text=True).stdout.split()[-1 if False else 2]

    def stop(self):
        for s in self.sessions:
            s.close()
        if getattr(self, "running", False):
            subprocess.run([self.ctl, "-D", self.data, "-m", "immediate", "stop"], capture_output=True, env=self.env, cwd=self.dir, **self.who)
        shutil.rmtree(self.dir, ignore_errors=True)


class MariaCopy(Copy):
    dialect, label = "mysql", "MariaDB"

    def start(self):
        self.server = find_tool("mariadbd", "mysqld")
        if not self.server:
            raise Missing("MariaDB or MySQL (mariadbd, mysqld) is not installed")
        self.label = "MariaDB" if "maria" in subprocess.run([self.server, "--version"], capture_output=True, text=True).stdout.lower() else "MySQL"
        self.who = plain_user()
        data, self.sock = os.path.join(self.dir, "data"), os.path.join(self.dir, "s")
        os.mkdir(data)
        if self.who:
            for x in (self.dir, data):
                os.chown(x, self.who["user"], self.who["group"])
        self.env = {**os.environ, "HOME": self.dir}
        if self.label == "MariaDB":
            install = find_tool("mariadb-install-db", "mysql_install_db")
            if not install:
                raise Missing("mariadb-install-db is not installed")
            cmd = [install, "--no-defaults", f"--datadir={data}", "--auth-root-authentication-method=normal", "--skip-test-db"]
        else:
            cmd = [self.server, "--no-defaults", "--initialize-insecure", f"--datadir={data}"]
        p = subprocess.run(cmd, capture_output=True, text=True, env=self.env, cwd=self.dir, timeout=180, **self.who)
        if p.returncode:
            raise Missing("the private server was not set up: " + clean((p.stderr or p.stdout)[-400:]))
        self.log = open(os.path.join(self.dir, "log"), "wb")
        self.p = subprocess.Popen([self.server, "--no-defaults", f"--datadir={data}", f"--socket={self.sock}", "--skip-networking", f"--pid-file={self.dir}/pid", "--innodb-lock-wait-timeout=5", "--secure-file-priv=" + self.dir, f"--tmpdir={self.dir}"], stdout=self.log, stderr=self.log, env=self.env, cwd=self.dir, **self.who)
        for _ in range(300):
            if os.path.exists(self.sock) or self.p.poll() is not None:
                break
            time.sleep(0.1)
        s = self.connect()
        s.run("CREATE DATABASE proof")
        s.close()

    def connect(self):
        s = mysql([f"--socket={self.sock}", "-u", "root"], env=self.env)
        try:
            s.run("USE proof")
        except DatabaseError:
            pass
        return s

    def version(self):
        return re.search(r"Ver (\S+)", subprocess.run([self.server, "--version"], capture_output=True, text=True).stdout)[1].split("-")[0]

    def stop(self):
        for s in self.sessions:
            s.close()
        if getattr(self, "p", None):
            self.p.kill()
            self.p.wait()
            self.log.close()
        shutil.rmtree(self.dir, ignore_errors=True)


class FirebirdCopy(Copy):
    """Embedded: no server and no network."""
    dialect, label = "firebird", "Firebird"

    def start(self):
        self.tool = shutil.which("isql-fb") or (shutil.which("isql") if "Firebird" in subprocess.run(["isql", "-z"], capture_output=True, text=True, stdin=subprocess.DEVNULL).stdout else None if shutil.which("isql") else None) if shutil.which("isql-fb") or shutil.which("isql") else None
        if not self.tool:
            raise Missing("Firebird (isql-fb) is not installed")
        self.env = {**os.environ, "FIREBIRD_LOCK": self.dir, "FIREBIRD_TMP": self.dir, "ISC_USER": "SYSDBA"}
        self.file = os.path.join(self.dir, "copy.fdb")
        p = subprocess.run([self.tool, "-q"], input=f"CREATE DATABASE '{self.file}' DEFAULT CHARACTER SET UTF8;\n", capture_output=True, text=True, env=self.env, cwd=self.dir, timeout=60)
        if not os.path.exists(self.file):
            raise Missing("the private Firebird file was not made: " + clean(p.stdout + p.stderr))

    def connect(self):
        return isql_fb(["-nowarnings", self.file], env=self.env, tool=self.tool)

    def version(self):
        t = subprocess.run([self.tool, "-z"], input="", capture_output=True, text=True, env=self.env).stdout
        m = re.search(r"V(\d+\.\d+\.\d+)", t)
        return m[1] if m else "unknown"


COPIES = {"sqlite": Copy, "postgres": PostgresCopy, "mysql": MariaCopy, "firebird": FirebirdCopy, "embedded": DuckCopy, "timeseries": PostgresCopy}


def copy_for(dialect):
    if dialect not in COPIES:
        raise Missing(f"there is no private copy for {dialect} here. Use a real test server of that kind (server.py), or a container that you run yourself")
    return COPIES[dialect]()


# ---------- servers that a person approved
def server(where):
    """A new session to a server. where: {"tool" or "driver", "args" or "connect", "password_from"}"""
    env = dict(os.environ)
    kind, args, name = where.get("tool"), [str(x) for x in where.get("args", [])], where.get("password_from")
    word = env.get(name) if name else None
    if name and word is None:
        raise Missing(f"the variable {name} is empty. The person sets it in the terminal, and nobody writes it down")
    if kind == "psql":
        if word:
            env["PGPASSWORD"] = word
        return psql(args, env=env)
    if kind in ("mysql", "mariadb"):
        if word:
            env["MYSQL_PWD"] = word
        return mysql(args, env=env, tool=kind)
    if kind == "sqlcmd":
        if word:
            env["SQLCMDPASSWORD"] = word
        return sqlcmd(args, env=env)
    if kind == "sqlplus":
        return sqlplus(args, env=env)
    if kind in ("isql-fb", "firebird"):
        if word:
            env["ISC_PASSWORD"] = word
        return isql_fb(args, env=env)
    if kind == "sqlite":
        return Inside(lambda: sqlite3.connect(args[0], isolation_level=None, timeout=1.0, check_same_thread=False), "sqlite", lambda db: db.interrupt())
    if where.get("driver"):
        words = where.get("connect", {})
        if word:
            words = words.replace("{password}", word) if isinstance(words, str) else {**words, where.get("password_key", "password"): word}
        return python_driver(where["driver"], words, where.get("dialect", "ansi"))
    raise Missing(f"unknown tool {kind!r}. Use psql, mysql, mariadb, sqlcmd, sqlplus, isql-fb, sqlite, or a Python driver such as pyodbc")


if __name__ == "__main__":
    for d, c in COPIES.items():
        try:
            with c() as x:
                s = x.session()
                print(f"{x.label} {x.version()}: {'works' if [str(v) for v in s.run('SELECT 1' + (' FROM RDB$DATABASE' if d == 'firebird' else ''))[0]] == ['1'] else 'answers wrong'}")
        except (Missing, DatabaseError, Late) as exc:
            print(f"{d}: {exc}")
    sys.exit(0)
