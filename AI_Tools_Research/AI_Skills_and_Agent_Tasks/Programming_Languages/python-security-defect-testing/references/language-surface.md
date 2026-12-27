# Python language surface

Every public standard library module, builtin, syntax node and startup hook, with its risk areas and what to test. `scripts/surface.py` reads these tables, so this file is both the reference and the data. `scripts/surface.py --self-check` compares it with the running interpreter and fails if anything is missing.

## Risk areas

| Code | Area |
|---|---|
| EXEC | Starts other programs |
| CODE | Loads or runs Python code |
| NATIVE | Runs or exposes C or other compiled code, raw memory |
| DESER | Rebuilds objects from stored data |
| PARSE | Parses data that may come from outside |
| FILE | Reads, writes, moves or deletes files |
| NET | Sends or receives over a network or local channel |
| CRYPTO | Hashing, keys, certificates, randomness for security |
| CONC | Threads, processes, async, locks, signals |
| SYS | Users, permissions, environment, operating system state |
| INFO | Can disclose code, memory, paths or credentials |
| RES | Can exhaust memory, CPU, disk or handles |
| NUM | Number, time or text behavior that changes results |
| DEV | Development tool that should not be reachable in production |
| LOGIC | No direct attack surface; test for correct use only |

## Standard library modules

| Module | Areas | What to test |
|---|---|---|
| abc | LOGIC | Abstract methods enforced; an ABC used as a permission check can be bypassed with register() |
| annotationlib | CODE | Evaluating annotations runs code from the annotated module (3.14 and later) |
| aifc | PARSE | Removed in 3.13; trusts chunk sizes in audio files |
| antigravity | DEV | Opens a browser on import; must not be shipped |
| argparse | PARSE FILE | type= converters, FileType opens files during parsing, fromfile_prefix_chars reads any file, abbreviations match unintended options |
| array | NATIVE PARSE | frombytes on untrusted lengths, item size differs by platform, byte order |
| ast | PARSE RES | literal_eval and parse can exhaust memory or stack on hostile input; compile of a tree runs code later |
| asyncio | NET CONC EXEC | Blocking calls in coroutines, lost tasks, cancellation cleanup, missing timeouts, unbounded queues, create_subprocess_shell |
| asynchat | NET PARSE | Removed in 3.12; unbounded input buffer |
| asyncore | NET CONC | Removed in 3.12; unmaintained event loop |
| atexit | CONC CODE | Handlers skipped on a kill signal; cleanup that must happen cannot rely on it |
| audioop | NATIVE PARSE | Removed in 3.13; C code on untrusted audio |
| base64 | PARSE | Non-alphabet characters are dropped unless validate=True; encoding is not encryption |
| bdb | DEV CODE | Debugger base; not reachable in production |
| binascii | PARSE NATIVE | Strict mode off by default in a2b_base64; crc32 is not an integrity control against attack |
| binhex | PARSE NATIVE | Only up to Python 3.10. Reads and writes the old BinHex format without limits. Which file still needs it, and what happens with a damaged one |
| bisect | LOGIC | List must already be sorted by the same key |
| builtins | CODE | Names can be replaced for the whole process; see the builtins table |
| bz2 | PARSE RES NATIVE | Small input can expand without limit; set max_length and total caps |
| calendar | NUM | Locale changes output; month and year bounds |
| cgi | NET PARSE RES | Removed in 3.13; no size limits by default |
| cgitb | INFO DEV | Removed in 3.13; sends source and variables to the browser |
| chunk | PARSE | Removed in 3.13; trusts chunk sizes |
| cmath | NUM | nan and inf results |
| cmd | PARSE EXEC | do_ methods reachable by typed input; do_shell |
| code | CODE | Interactive interpreter; remote access means full control |
| codecs | PARSE FILE | Error handlers such as ignore can drop characters after validation |
| codeop | CODE | Compiles input |
| collections | RES LOGIC | defaultdict grows on reads; namedtuple field names from input; deque without maxlen |
| colorsys | NUM | Range of inputs |
| compileall | CODE FILE | Writes .pyc files that run later; folder permissions |
| compression | PARSE RES | 3.14 package including zstd; same expansion limits as gzip |
| concurrent | CONC | Exceptions stay hidden until result() is called; unbounded submit queue; process pools use pickle |
| configparser | PARSE | Interpolation of untrusted values, duplicate keys, values are always text |
| contextlib | CONC RES | suppress() hides failures; generator context managers without try and finally leak |
| contextvars | CONC | Context leaking between tasks or requests |
| copy | CODE LOGIC | Calls __copy__, __deepcopy__ and __reduce_ex__; shallow copies share inner objects |
| copyreg | DESER CODE | Changes how objects are rebuilt for the whole process |
| cProfile | DEV INFO | Profiling output discloses paths; run() executes text |
| crypt | CRYPTO | Removed in 3.13; platform hashes, weak defaults |
| csv | PARSE RES | Spreadsheet formula injection on output, field size limit, dialect sniffing |
| ctypes | NATIVE CODE | Library search path, wrong argtypes or restype, buffer sizes, pointers kept after free, callbacks collected while in use |
| curses | NATIVE SYS | Terminal control sequences in displayed text |
| dataclasses | CODE LOGIC | No type checks at runtime; make_dataclass builds code from names; mutable defaults |
| datetime | NUM PARSE | Naive and aware values mixed, utcnow, daylight saving, fromisoformat accepts more in newer versions |
| dbm | DESER FILE NATIVE | dumb backend parses its index as Python literals; file permissions |
| decimal | NUM RES | Context precision, very large exponents use much memory, float to Decimal conversion |
| difflib | RES | Slow on large or hostile input |
| dis | DEV INFO | Disassembly on malformed code |
| distutils | CODE EXEC | Removed in 3.12; runs setup code and shell commands |
| doctest | DEV CODE | Runs code found in text |
| email | PARSE NET RES | Header injection with newlines, legacy policy defaults, nested parts, attachment file names |
| encodings | PARSE CODE | Imports a module by codec name; idna and punycode slow on long input |
| ensurepip | CODE | Installs bundled packages |
| enum | LOGIC | Values looked up from input raise ValueError; Flag boundary behavior |
| errno | LOGIC | Codes differ by platform |
| faulthandler | INFO DEV | Writes tracebacks to a chosen file; crash functions |
| fcntl | NATIVE FILE CONC | Advisory locks only, ioctl buffer sizes, locks lost when any handle to the file closes |
| filecmp | FILE | shallow=True compares metadata, not content |
| fileinput | FILE | Opens names from the command line, inplace rewrite |
| fnmatch | PARSE RES | Pattern from input, case rules differ by platform |
| formatter | LOGIC | Removed in 3.10 |
| fractions | NUM RES | Very large numerators |
| ftplib | NET CRYPTO | Clear text unless FTP_TLS and prot_p, command injection with newlines, server-chosen passive address |
| functools | RES CONC | lru_cache keeps arguments alive, including secrets; cached methods leak instances; cached_property is not locked |
| gc | INFO RES | get_objects exposes everything in memory; disabling it leaks cycles |
| genericpath | FILE | Used through os.path; same races as os.path.exists |
| getopt | PARSE | Abbreviated options |
| getpass | SYS CRYPTO | getuser reads environment variables, so it is not proof of identity; echo fallback warning |
| gettext | PARSE FILE CODE | Catalog files from untrusted folders; plural forms are compiled |
| glob | FILE | User text needs glob.escape; symbolic links; recursion depth |
| graphlib | LOGIC | CycleError handled |
| grp | SYS | Lookup failures, network directory delays |
| gzip | PARSE RES | Expansion limit, concatenated members, stored file name |
| hashlib | CRYPTO | md5 and sha1 for security, plain hashes for passwords, pbkdf2 rounds, usedforsecurity |
| heapq | LOGIC | Items must be comparable; ties |
| hmac | CRYPTO | compare_digest instead of ==, key length, digestmod |
| html | PARSE | escape(quote=False); HTMLParser is not a sanitizer |
| http | NET PARSE | http.server is for development; cookies without Secure and HttpOnly; client sends whatever host it is given; no default timeout |
| idlelib | DEV CODE | Editor with a code-running socket |
| imaplib | NET PARSE CRYPTO | Clear text without IMAP4_SSL, literals of any size, command injection |
| imghdr | PARSE | Removed in 3.13; type guess is not validation |
| imp | CODE | Removed in 3.12; loads code from paths |
| importlib | CODE | Module name or path from input, reload state, custom finders and loaders, resources from untrusted packages |
| inspect | INFO CODE | Reads source and frames; signature may evaluate annotations |
| io | FILE PARSE | Text mode encoding defaults, newline handling, short reads on raw streams |
| ipaddress | PARSE NET | is_private and is_global rules, IPv4 mapped IPv6, use before connecting and again after DNS |
| itertools | RES | tee, product and count can grow without limit |
| json | PARSE RES | Deep nesting, very large integers, NaN accepted, duplicate keys, object_hook |
| keyword | LOGIC | Lists change by version |
| lib2to3 | PARSE DEV | Removed in 3.13 |
| linecache | FILE INFO | Reads files by name for tracebacks |
| locale | SYS NUM CONC | setlocale changes the whole process and is not thread safe |
| logging | FILE NET CODE INFO | config uses eval, listen() accepts code over a socket, SocketHandler uses pickle, secrets and newlines in messages |
| lzma | PARSE RES NATIVE | Set memlimit; expansion limit |
| mailbox | FILE PARSE CONC | Locking between programs, deep MIME parts |
| mailcap | EXEC PARSE | Removed in 3.13; shell injection in findmatch |
| marshal | DESER NATIVE | Untrusted data can crash or run code |
| math | NUM RES | nan comparisons, domain errors, factorial and comb on large input |
| mimetypes | FILE PARSE | Guess from a name is not validation; reads system files |
| mmap | NATIVE FILE | Bounds after the file shrinks, shared changes, permissions |
| modulefinder | DEV CODE | Reads code to find imports |
| msilib | FILE NATIVE | Removed in 3.13; Windows only |
| msvcrt | NATIVE SYS | Windows handles, locking regions |
| multiprocessing | CONC DESER NET EXEC | Connections and queues use pickle, authkey, fork with threads, shared memory cleanup, managers on a network address |
| netrc | FILE CRYPTO | Stored credentials, file permissions |
| nis | NET SYS | Removed in 3.13 |
| nntplib | NET | Removed in 3.13; clear text |
| nt | SYS FILE EXEC | Windows side of os; same tests as os |
| ntpath | FILE | Drive, UNC, reserved device names and alternate stream names |
| nturl2path | PARSE FILE | URL to Windows path conversion |
| numbers | LOGIC | Type checks accept unexpected number types |
| opcode | DEV | Changes by version |
| operator | CODE LOGIC | attrgetter and methodcaller with names from input reach private attributes |
| optparse | PARSE | type and callback options |
| os | EXEC FILE SYS CONC | system, exec and spawn families, path races, symlinks, umask and chmod, setuid order, environment, fork with threads |
| ossaudiodev | NATIVE | Removed in 3.13 |
| parser | PARSE | Removed in 3.10 |
| pathlib | FILE | Joining an absolute path discards the base, resolve() then compare, symlinks, races |
| pdb | DEV CODE | Reads .pdbrc from the current folder; breakpoints left in code |
| pickle | DESER CODE | Any untrusted data runs code; restrict find_class |
| pickletools | DEV PARSE | Safe to read a pickle without loading it |
| pipes | EXEC | Removed in 3.13; builds shell commands |
| pkgutil | CODE FILE | Loads modules found on a path; get_data path |
| platform | SYS EXEC INFO | May start helper programs; discloses system details |
| plistlib | PARSE RES | Binary format sizes, date bounds |
| poplib | NET CRYPTO | Clear text without POP3_SSL or stls, line limits |
| posix | SYS FILE EXEC | Unix side of os; same tests as os |
| posixpath | FILE | commonpath instead of startswith for containment |
| pprint | INFO | Calls __repr__ on objects; secrets in output |
| profile | DEV CODE | run() executes text |
| pstats | DEV DESER | Loads marshal data |
| pty | EXEC SYS | spawn, terminal escape sequences |
| pwd | SYS | Lookup failures, network directory delays |
| py_compile | CODE FILE | Writes .pyc files that run later |
| pyclbr | DEV PARSE | Reads source without importing |
| pydoc | DEV CODE INFO NET | Imports modules to document them; its web server exposes them |
| pydoc_data | LOGIC | Static text |
| pyexpat | PARSE NATIVE RES | Entity expansion limits depend on the bundled libexpat version |
| queue | CONC RES | Unbounded by default, get without timeout, shutdown |
| quopri | PARSE | Malformed input |
| random | CRYPTO NUM | Predictable; never for tokens, keys, salts or security choices |
| re | PARSE RES | Slow patterns on hostile text, match instead of fullmatch, $ matches before a newline, user text needs re.escape |
| readline | FILE INFO | History file stores typed secrets |
| reprlib | LOGIC | Truncated output |
| resource | SYS RES | Limits not available on Windows; soft and hard limits |
| rlcompleter | DEV CODE | Completion can call attributes |
| runpy | CODE | Runs modules or paths by name |
| sched | CONC | One slow event delays all others |
| secrets | CRYPTO | Right choice for tokens; check length |
| select | NET CONC | File descriptor limit in select(), spurious wakeups |
| selectors | NET CONC | Stale registrations after close |
| shelve | DESER FILE | Uses pickle |
| shlex | PARSE EXEC | quote() is for Unix shells only; split() is not a security check |
| shutil | FILE EXEC | unpack_archive path checks, rmtree and symlinks, copy permissions, which() search path |
| signal | CONC | Only async-safe work in handlers, main thread only, interrupted calls |
| site | CODE SYS | .pth files, sitecustomize and the user site folder run code at startup |
| smtpd | NET | Removed in 3.12 |
| smtplib | NET CRYPTO | starttls needs a context to check the certificate, address and header injection, no default timeout |
| sndhdr | PARSE | Removed in 3.13 |
| socket | NET RES | No default timeout, recv can return less than asked, bind address, reuse options, DNS results |
| socketserver | NET CONC RES | One thread per connection without limit, no timeout, handler exceptions |
| spwd | SYS CRYPTO | Removed in 3.13; reads password hashes |
| sqlite3 | NATIVE PARSE FILE | SQL built from text, load_extension, untrusted database files, threads, transactions |
| sre_compile | LOGIC | Internal to re; deprecated |
| sre_constants | LOGIC | Internal to re; deprecated |
| sre_parse | LOGIC | Internal to re; deprecated |
| ssl | NET CRYPTO NATIVE | Certificate and host checks, protocol versions, ciphers, key files, session reuse |
| stat | FILE SYS | Mode bits; checks before use are races |
| statistics | NUM | nan and empty data |
| string | PARSE INFO | Formatter and str.format with a format from input can read attributes |
| stringprep | NUM PARSE | Unicode tables fixed at an old version |
| struct | PARSE NATIVE | Byte order and padding, length checks before unpack, unpack_from offsets |
| subprocess | EXEC | shell=True, argument injection with a leading dash, search path, inherited handles and environment, no default timeout, unread pipes deadlock |
| sunau | PARSE | Removed in 3.13 |
| symbol | PARSE | Removed in 3.10 |
| symtable | DEV PARSE | Compiles input |
| sys | CODE SYS INFO | path and meta_path changes, settrace, _getframe, recursion limit, argv |
| sysconfig | SYS INFO | Build paths disclosed |
| syslog | INFO | Newlines and secrets in messages |
| tabnanny | DEV | Reads source |
| tarfile | FILE PARSE RES | Path, link and device members; use the data filter; default filter differs by version; expansion |
| telnetlib | NET | Removed in 3.13; clear text |
| tempfile | FILE CONC | mktemp race, predictable folders, delete behavior on Windows |
| termios | SYS NATIVE | Restore settings after errors |
| test | DEV | Interpreter test suite; must not be shipped |
| textwrap | RES | Very long lines |
| this | LOGIC | Prints text on import |
| threading | CONC | Shared state without a lock, lock order, daemon threads killed mid-write, exceptions in threads |
| time | NUM | time() can go backwards; use monotonic for timeouts |
| timeit | DEV CODE | Executes text |
| tkinter | NATIVE CODE | Tcl commands built from input, calls from other threads |
| token | LOGIC | Changes by version |
| tokenize | PARSE FILE | Source encoding declaration |
| tomllib | PARSE RES | Nesting depth and size; must be opened in binary mode |
| trace | DEV CODE | Runs programs |
| traceback | INFO | Paths and values shown to users |
| tracemalloc | DEV INFO DESER | Snapshot.load uses pickle |
| tty | SYS | Restore settings after errors |
| turtle | DEV FILE | Reads turtle.cfg from the current folder |
| turtledemo | DEV | Must not be shipped |
| types | CODE | FunctionType and CodeType build runnable code |
| typing | CODE LOGIC | get_type_hints evaluates text annotations; hints are not enforced |
| unicodedata | NUM PARSE | Normalize before comparing; look-alike characters; table version |
| unittest | DEV | mock left in production paths |
| urllib | NET PARSE FILE | file and ftp schemes accepted, no default timeout, redirects, parser differences, server-side request forgery |
| uu | PARSE FILE | Removed in 3.13; writes to a name in the data |
| uuid | CRYPTO INFO | uuid1 discloses host and time; UUIDs are identifiers, not secrets |
| venv | CODE FILE | Creates environments; activation scripts |
| warnings | INFO | Security warnings silenced |
| wave | PARSE | Header sizes |
| weakref | CONC | Object may vanish between check and use |
| webbrowser | EXEC | URL from input, BROWSER variable |
| winreg | SYS FILE | Windows registry permissions and redirection |
| winsound | SYS | File name from input |
| wsgiref | NET PARSE | Development server; header checks |
| xdrlib | PARSE | Removed in 3.13; trusts lengths |
| xml | PARSE RES NET | Entity expansion, external entities in some parsers, deep nesting |
| xmlrpc | NET PARSE CODE | Dotted method names reach attributes, no authentication, expansion |
| zipapp | CODE FILE | Builds runnable archives |
| zipfile | PARSE FILE RES | Expansion limit, duplicate names, links, names after extraction |
| zipimport | CODE | Imports code from zip files on the path |
| zlib | PARSE RES NATIVE | Use decompressobj with max_length |
| zoneinfo | PARSE FILE | Key from input selects a file; missing tzdata |

## Builtins

| Builtins | Areas | What to test |
|---|---|---|
| eval exec compile | CODE | No outside text; restricted globals are not a sandbox |
| `__import__` `__build_class__` `__loader__` `__spec__` | CODE | Name from input; replaced hooks |
| breakpoint help copyright credits license exit quit | DEV | Left in shipped code; breakpoint runs whatever PYTHONBREAKPOINT names |
| input | PARSE | Length, control characters, blocking |
| open | FILE | Path from input, mode, encoding, symlinks, closing, integer file descriptors |
| getattr setattr delattr hasattr vars dir | CODE INFO | Attribute name from input reaches private or dunder names; hasattr runs properties |
| globals locals | CODE INFO | Passed to templates or format |
| type super object | CODE LOGIC | Three-argument type() builds classes; mixed inheritance skips checks |
| property classmethod staticmethod | LOGIC | Side effects in getters |
| isinstance issubclass callable | LOGIC | bool is an int; `__class__` and `__instancecheck__` can lie |
| int float complex | PARSE NUM RES | Underscores, whitespace, Unicode digits, nan and inf accepted; digit limit for very long text |
| bool | NUM | Text "False" is true |
| str repr ascii format print | INFO NUM | bytes to text by mistake; secrets in repr; format spec from input |
| bytes bytearray memoryview | NATIVE RES | bytes(n) allocates n bytes; views keep buffers alive |
| chr ord hex oct bin | NUM | Range errors |
| hash id | NUM INFO | hash is randomized per process for text; id is reused |
| pow divmod round abs | NUM RES | Huge powers; round uses banker's rounding |
| list dict set frozenset tuple | RES LOGIC | Changed while iterated, shared references |
| range slice enumerate zip map filter reversed sorted iter next aiter anext | LOGIC RES | zip drops extra items without strict=True; next without default; used-up iterators |
| len min max sum all any | LOGIC NUM | Empty input; all([]) is True; nan ordering |
| `__debug__` | LOGIC | Code under assert and `__debug__` disappears with -O |
| `__doc__` `__name__` `__package__` Ellipsis None True False NotImplemented | LOGIC | NotImplemented used as a truth value |

## Syntax

Every node class in the ast module belongs to one of these rows.

| Syntax nodes | Areas | What to test |
|---|---|---|
| Import ImportFrom alias | CODE | Runs the module; import order, circular imports, names that shadow the standard library, missing packages an attacker could publish |
| Call keyword Starred | LOGIC | `**options` from input overrides safety arguments |
| Assert | LOGIC | Removed with -O; never a security check |
| Try TryStar ExceptHandler Raise | LOGIC | Swallowed errors, too broad catches, state left half changed, return in finally, fail open or closed |
| With AsyncWith withitem | RES CONC | Exit runs on every path; exit that returns True hides errors |
| FunctionDef AsyncFunctionDef Lambda Return arguments arg | LOGIC | Mutable defaults shared between calls, late binding in closures, mixed return types |
| ClassDef | CODE LOGIC | Metaclass and `__init_subclass__` run code; class-level mutable state shared by instances |
| Global Nonlocal | CONC | Shared state changed from several threads or requests |
| Await AsyncFor Yield YieldFrom GeneratorExp ListComp SetComp DictComp comprehension | CONC RES | State can change at every await; unfinished generators hold resources; unbounded input |
| If IfExp While For Break Continue Match match_case MatchValue MatchSingleton MatchSequence MatchMapping MatchClass MatchStar MatchAs MatchOr | LOGIC RES | Missing default case, truthiness of 0 and empty text, loops without an exit limit, else on loops |
| Compare Eq NotEq Lt LtE Gt GtE Is IsNot In NotIn | LOGIC CRYPTO | is with literals, == on secrets, nan, chained comparisons, substring match with in |
| BoolOp And Or UnaryOp Not UAdd USub Invert | LOGIC | Precedence; or used for defaults replaces 0 |
| BinOp Add Sub Mult Div FloorDiv Mod Pow MatMult LShift RShift BitAnd BitOr BitXor | NUM RES | Division by zero, float rounding, floor division of negatives, huge shifts and powers; Python integers do not wrap but device registers do |
| Constant JoinedStr FormattedValue TemplateStr Interpolation | PARSE | Text built for SQL, shell, HTML, paths or prompts |
| Subscript Slice Index ExtSlice | LOGIC | Negative index wraps silently; slices never raise on short data |
| Attribute Name Load Store Del AugLoad AugStore Param | CODE LOGIC | Private names are only a convention; module names shadowed by variables |
| Assign AugAssign AnnAssign NamedExpr Delete Tuple List Set Dict TypeAlias TypeVar ParamSpec TypeVarTuple type_param | LOGIC | += on shared lists, non-atomic updates between threads, unpacking of the wrong length |
| Module Interactive Expression FunctionType Suite Expr Pass TypeIgnore type_ignore | LOGIC | Statement with no effect, unfinished code |
| AST mod stmt expr expr_context boolop operator unaryop cmpop excepthandler pattern slice Num Str Bytes NameConstant Ellipsis | LOGIC | Base and retired classes; nothing to test |

## Hooks that run without being called

| Hook | Areas | What to test |
|---|---|---|
| `__reduce__` `__reduce_ex__` `__setstate__` `__getstate__` `__getnewargs__` | DESER | Run while loading or copying objects |
| `__del__` | CONC RES | Unknown time and thread; exceptions ignored |
| `__getattr__` `__getattribute__` `__setattr__` `__get__` `__set__` `__set_name__` | CODE | Side effects or proxies on attribute access |
| `__eq__` `__hash__` `__bool__` `__len__` `__contains__` `__lt__` | LOGIC | Objects from outside decide the answer to a check |
| `__enter__` `__exit__` `__aenter__` `__aexit__` | RES | Cleanup on error |
| `__init_subclass__` `__class_getitem__` `__prepare__` `__instancecheck__` | CODE | Run at class creation or type check |
| `__format__` `__str__` `__repr__` `__fspath__` `__index__` | INFO CODE | Run by logging, formatting and path functions |
| sys.meta_path sys.path_hooks sys.path sys.modules | CODE | Order decides which code is loaded; writable folders on the path |
| .pth files, sitecustomize, usercustomize, `__pycache__`, `__main__.py`, `__init__.py`, conftest.py | CODE | Run at startup, import or test time without appearing in the code |
| PYTHONPATH PYTHONSTARTUP PYTHONHOME PYTHONBREAKPOINT PYTHONINSPECT PYTHONOPTIMIZE PYTHONWARNINGS PYTHONSAFEPATH PYTHONUSERBASE | SYS CODE | Environment variables that change which code runs or remove asserts |
| setup.py, build backends in pyproject.toml, entry points, console scripts | CODE | Run during install or start with the installer's rights |
