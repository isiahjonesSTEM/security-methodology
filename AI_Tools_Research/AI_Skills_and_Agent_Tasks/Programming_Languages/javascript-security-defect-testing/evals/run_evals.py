#!/usr/bin/env python3
"""Test the skill's own tools: detection on labeled samples, packages, old versions, proofs, fixes and the hand over.

  python3 evals/run_evals.py          needs git and Node.js 18 or later; every version found is used for the proofs
                                      (more versions: NODES=/folder/with/versions python3 evals/run_evals.py)

Everything runs in temporary folders on this machine. GitHub and the vulnerability service are replaced by stand-ins.
"""
import collections
import datetime as dt
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS, SAMPLES = os.path.join(HERE, "..", "scripts"), os.path.join(HERE, "samples")
WORKFLOW = os.path.join(HERE, "..", "..", "..", "Workflow_and_Traceability")
CATALOG = os.path.join(HERE, "..", "..", "..", "catalog.json")
sys.path[:0] = [SCRIPTS, HERE]
import deps         # noqa: E402
import jsmodel      # noqa: E402
import marks        # noqa: E402
import patterns     # noqa: E402
import proof_cases  # noqa: E402
import prove        # noqa: E402
import rules        # noqa: E402
import scan         # noqa: E402

os.environ.update(ACTOR_BY="Test bot", ACTOR_MODEL="Model A 1", ACTOR_SESSION="s1", ACTOR_WHY="It is a test of the skill")      # an AI says who it is and why
os.environ["SCAN_DEBUG"] = "1"                  # a check that fails is an error here, not a note
checks = []


def expect(name, ok, detail=""):
    checks.append(bool(ok))
    print(f"{'pass' if ok else 'FAIL'}  {name}{'' if ok else '  <- ' + str(detail)[-900:]}", flush=True)


def run(*cmd, env=None, cwd=None):
    p = subprocess.run([sys.executable if c == "PY" else c for c in cmd], capture_output=True, text=True, env=dict(os.environ, **(env or {})), cwd=cwd)
    return p.returncode, p.stdout + p.stderr


def tool(name, *args, **kw):
    return run("PY", os.path.join(SCRIPTS, name + ".py"), *args, **kw)


def write(root, files):
    for name, body in files.items():
        path = os.path.join(root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb" if isinstance(body, bytes) else "w") as fh:
            fh.write(body)


def found(root, **kw):
    return {(f["file"], f["line"], f["rule"]) for f in scan.scan(root, **kw)["findings"]}


# ---------------------------------------------------------------- reading and detection
ID = r"JS-[A-Z]{3}-\d\d"
FOLDERS = {"clean": "correct code, nothing reported", "page": "pages, React, Vue, Angular and a service worker", "open_server": "a server without its protections", "device": "a script on a small engine", "electron": "an operator program with Electron",
           "extension": "a browser extension", "phone": "a phone app", "mcp": "a tool server for AI agents", "cloud": "cloud functions", "old": "JScript, old pages and old TypeScript", "node_red": "Node-RED settings and flows"}


def labels(root):
    """What the samples say about themselves: in comments, or in expected.json where a file cannot have any."""
    out = set()
    for d, _, fs in os.walk(root):
        for n in fs:
            path = os.path.join(d, n)
            rel = os.path.relpath(path, root).replace(os.sep, "/")
            with open(path, encoding="utf-8", errors="replace") as fh:
                body = fh.read()
            if n == "expected.json":
                out |= {(os.path.relpath(os.path.join(d, a), root).replace(os.sep, "/"), int(k), r) for a, b in json.loads(body).items() for k, xs in b.items() for r in xs}
                continue
            for i, line in enumerate(body.split("\n"), 1):
                m = re.search(r"EXPECT(-NEXT)? (JS-.*)", line)
                if m:
                    out |= {(rel, i + bool(m[1]), r) for r in re.findall(ID, m[2])}
    return out


def project(d, name="project"):
    """A copy of a sample project under the real file names. In the catalog, build files end with .sample, so that no service reads them as ours."""
    here = shutil.copytree(os.path.join(SAMPLES, name), os.path.join(d, name))
    for b, _, fs in os.walk(here):
        for n in fs:
            if n.endswith(".sample"):
                os.rename(os.path.join(b, n), os.path.join(b, n[:-7]))
    return here


def detection(d):
    want_all, hit_all, extra_all, covered = 0, 0, 0, set()
    top = os.path.join(d, "top")
    os.makedirs(top)
    for n in os.listdir(SAMPLES):
        if n.endswith((".js", ".ts")):
            shutil.copy(os.path.join(SAMPLES, n), top)

    def compare(root):
        nonlocal want_all, hit_all, extra_all, covered
        want, got = labels(root), {x for x in found(root) if x[2].startswith("JS-")}
        want_all, hit_all, extra_all, covered = want_all + len(want), hit_all + len(want & got), extra_all + len(got - want), covered | {r for _, _, r in want}
        return want, got
    want, got = compare(top)
    for name in sorted(os.listdir(top)):
        w, g = ({x for x in s if x[0] == name} for s in (want, got))
        expect(f"{name}: " + ("every planted defect found, nothing else reported" if w else "used by the others, nothing reported"), w == g, f"missed {sorted(w - g)} extra {sorted(g - w)}")
    for folder, text in FOLDERS.items():
        want, got = compare(os.path.join(SAMPLES, folder))
        expect(f"{folder}: {text}", want == got and bool(want) == (folder != "clean"), f"missed {sorted(want - got)} extra {sorted(got - want)}")
    want, got = compare(project(d))
    expect("a project with packages, settings, containers, builds and start scripts", want == got, f"missed {sorted(want - got)} extra {sorted(got - want)}")
    print(f"      labeled defects {want_all}, found {hit_all}, missed {want_all - hit_all}, false alarms {extra_all}; precision {hit_all / max(1, hit_all + extra_all):.0%}, recall {hit_all / want_all:.0%}")
    covered |= {"JS-PKG-01", "JS-QLT-02", "JS-ANA-01"}           # these are tested below
    missing = set(rules.RULES) - covered
    expect("every check has at least one test", not missing, missing)
    with open(os.path.join(HERE, "..", "references", "checks.md"), encoding="utf-8") as fh:
        expect("the reference page matches the rules in the code", fh.read() == rules.page())
    with open(os.path.join(HERE, "..", "references", "coding-standards.md"), encoding="utf-8") as fh:
        expect("the coding standards page matches the rules in the code", fh.read() == rules.standards())
    bad = "const { exec } = require('child_process');\nexports.go = (done) => exec(process.argv[2], done);\n"
    write(d, {"a/a.js": bad})
    one = {f["fingerprint"] for f in scan.scan(os.path.join(d, "a"))["findings"] if f["rule"] == "JS-CMD-01"}
    write(d, {"a/a.js": "// moved\n\n\n" + bad})
    expect("a finding keeps its ID when lines move", one and one == {f["fingerprint"] for f in scan.scan(os.path.join(d, "a"))["findings"] if f["rule"] == "JS-CMD-01"}, one)
    fp = next(iter(one), "")
    entry = {"fingerprint": fp, "decision": "accepted_risk", "reason": "r", "approved_by": "p", "approved_on": "2026-01-01", "expires": "2026-02-01"}
    states = [next(f for f in scan.scan(os.path.join(d, "a"), {fp: entry}, dt.date(2026, m, 15))["findings"] if f["fingerprint"] == fp)["status"] for m in (1, 3)]
    expect("an accepted risk opens again when its date passes", states == ["accepted_risk", "open"], states)
    write(d, {"b/b.js": "'use strict';\n" + "".join(f"exports.f{i} = () => {{\n  return {i};\n}};\n\n" for i in range(900))})
    expect("a very long file is reported", any(r == "JS-QLT-02" for _, _, r in found(os.path.join(d, "b"))))


SOURCE_NEW = r"""#!/usr/bin/env node
'use strict';
import def, { a as b } from './x.js';
import data from './d.json' with { type: 'json' };
export * as all from "./y.js";
export default class Pump extends Base {
  #speed = 1_000n; static { Pump.count = 0; } static #n = 0;
  get speed() { return this.#speed ?? 0; } set speed(v) { this.#speed ||= v; }
  async *[Symbol.asyncIterator]() { for await (const x of this.list?.items?.[0] ?? []) yield* x; }
  constructor({ a = 1, ...rest } = {}, [first, , third] = []) { super(); if (new.target === Pump) rest; }
}
const re = a / b / c, rx = /[/\]]+(?<name>x)\k<name>/dgi, t = tag`a${`b${1 + 1}`}c`;
const f = async ({ x }) => ({ x, async go() {}, 'k-1': 2, [x]: 3 }), g = x => y => x ** y;
label: for (let i = 0, j = 9; i < j; i++, j--) { if (i in rest) continue label; else break label }
try { throw f } catch { } finally { delete a?.b; void 0 }
let let_ = a
++b
var x = a ? (b, c) : d => ({}).y
"""
SOURCE_TS = r"""
declare module 'x' { export function f(a: number): string; }
namespace A.B { export const c = 1; }
abstract class P<T extends object = {}> implements I, J<T> { constructor(private readonly a: string, public b?: number) { super(); } declare c: T; abstract go(): void; m<U>(this: P<T>, x: U): x is U { return true } }
enum Mode { Off = 1 << 0, On = Off | 2, Name = 'x' } const enum Q { A }
type F<T> = T extends (infer U)[] ? { readonly [K in keyof T]-?: T[K] } : `a${string}` | unique symbol;
function o(a: string): void; function o(a: any, ...r: number[]) { let v = <any>a as unknown as string; return v!.length satisfies number; }
let h = async <T,>(x: T): Promise<T> => x, k = a < b, m = f<string>(1);
@Component({ a: 1 }) export class D { @Input() x!: string; @On('y') go(@Body() b: B) {} accessor z = 1; }
export type { Z } from './z'; import type { Y } from './y'; import fs = require('fs'); export = A;
"""


def reading(d):
    u = jsmodel.Unit("new.mjs", SOURCE_NEW)
    names = {f.scope for f in u.functions}
    expect("classes, private fields, destructuring, templates, patterns, chains and modules are read", not u.problems and any("speed" in n for n in names) and any("constructor" in n for n in names), (u.problems, names))
    t = jsmodel.Unit("new.ts", SOURCE_TS)
    expect("TypeScript with types, enums, namespaces, overloads and decorators is read", not t.problems and any(f.scope.endswith("go") for f in t.functions), (t.problems, [f.scope for f in t.functions]))
    old = jsmodel.Unit("old.js", "<!-- hide\nwith (document) { write('x') }\nvar a = 010, s = '\\101'; function f(a, a) { return arguments.callee }\nif (a) function g() {}\n--> end\n")
    expect("old JavaScript is read", not old.problems and [f.scope for f in old.functions] == ["f", "g"], (old.problems, [f.scope for f in old.functions]))
    jsx = jsmodel.Unit("a.jsx", "const A = ({ list }) => <><p title='a>b' {...x}>it's {list.map((x) => <B key={x.id}>{x.n}</B>)}</p></>;\n")
    expect("JSX is read", not jsx.problems, jsx.problems)
    keep = {"in/msg.js": "'use strict';\nclass Msg {\n  constructor(name) { this.name = name; }\n  getName() { return this.name; }\n}\nmodule.exports = Msg;\n",
            "in/page.js": "'use strict';\nconst express = require('express');\nconst Msg = require('./msg');\nconst store = require('./store');\nconst app = express();\napp.get('/file', (req, res) => store.open(new Msg(req.query.n), res));\n",
            "in/store.js": "'use strict';\nconst fs = require('fs');\nconst path = require('path');\nexports.open = (m, res) => {\n  fs.readFile(path.join('/data', m.getName()), (err, data) => (err ? res.sendStatus(404) : res.send(data)));\n};\n"}
    write(d, keep)
    expect("outside data is followed through a class into another file", ("in/store.js", 5, "JS-FIL-01") in found(d), found(d))
    write(d, {"in/store.js": keep["in/store.js"].replace("  fs.readFile", "  if (!/^[a-z]+$/.test(m.getName())) return res.sendStatus(400);\n  fs.readFile")})
    expect("a check of the name clears it", not any(r == "JS-FIL-01" for _, _, r in found(d)), found(d))
    write(d, {"b.coffee": "x = 1\n", "c/c.js": b"\0\0\0\1binary", "old/d.js": "// Gr\u00f6\u00dfe\nvar d = 1;\n".encode("cp1252")})
    odd = {x["file"]: x["reason"] for x in scan.scan(d)["not_scanned"]}
    expect("other languages and binary content are reported as not read, and old character sets are read", "b.coffee" in odd and "c/c.js" in odd and "old/d.js" not in odd, odd)
    write(d, {"test/t.test.js": "const { exec } = require('child_process');\nexec(process.argv[2]);\n"})
    expect("test code is left out and said so, unless it is asked for", not any("t.test.js" in f for f, _, _ in found(d)) and "test/t.test.js" in scan.scan(d)["tests_left_out"] and any("t.test.js" in f for f, _, _ in found(d, tests=True)), scan.scan(d)["tests_left_out"])
    slow = [r"^(\w+\s?)*$", r"^(a|a)*b", r"\s+$", r"<[^>]+>", r"^\s*(\/?)\s*([^\s\/]+)"]
    quick = [r"^\d+$", r"^[a-z0-9-]{1,40}$", r"\s+", r"^[\w.+-]+@[\w-]+\.[\w.-]+$", r'"[^"]*"', r"[?#].*$"]
    expect("slow patterns are told from quick ones", all(map(patterns.slow, slow)) and not any(map(patterns.slow, quick)), [p for p in slow if not patterns.slow(p)] + [p for p in quick if patterns.slow(p)])
    marked, node = marks.mark(u)[0], list(prove.homes().values())[-1]
    write(d, {"m.mjs": marked})
    code, out = run(node, "--check", os.path.join(d, "m.mjs"))
    expect("the marks of the prover leave the code valid and the lines in place", code == 0 and marked.count("\n") == SOURCE_NEW.count("\n") and "__proofRan(" in marked, out)


def surface_check(d):
    code, out = tool("surface", "--self-check")
    expect("every public name of every Node.js on this machine is classified", code == 0 and "compared, 0 not listed" in out, out)
    import contextlib
    import io

    import surface
    page = surface.PAGE
    with open(page, encoding="utf-8") as fh:
        body = fh.read()
    surface.PAGE = os.path.join(d, "s.md")
    with open(surface.PAGE, "w", encoding="utf-8") as fh:
        fh.write(re.sub(r"\bexecFile\b", "x", body))
    with contextlib.redirect_stdout(io.StringIO()) as text:
        code = surface.self_check()
    surface.PAGE = page
    expect("a function missing from the surface is noticed", code == 1 and "child_process.execFile" in text.getvalue(), text.getvalue()[-300:])
    code, out = tool("surface", SAMPLES)
    expect("the surface of a project is listed, with plant packages and Node-RED nodes", code == 0 and all(x in out for x in ("child_process", "modbus-serial", "Node-RED nodes", "test:")), out)


# ---------------------------------------------------------------- old and new versions, packages
def versions(d):
    dates = {k: v for k, v in deps.load_dates().items() if isinstance(v, dict)}
    out = lambda p, v: bool(deps.ended(deps.cycle(p, v, dates)[1], "2026-12-28"))
    cases = [("nodejs", "18", True), ("nodejs", "20", True), ("nodejs", "24", False), ("nodejs", "26", False), ("angularjs", "1.8", True), ("jquery", "1.12", True), ("jquery", "3.7", False)]
    expect("old and current versions are told apart", all(out(p, v) == w for p, v, w in cases), [(p, v, deps.cycle(p, v, dates)) for p, v, _ in cases])
    write(d, {"package.json": json.dumps({"name": "x", "version": "1.0.0", "private": True, "dependencies": {"minimist": "1.2.5", "lodash": "^4.17.20", "@plant/inner": "1.0.0"}}, indent=1),
              "package-lock.json": json.dumps({"name": "x", "version": "1.0.0", "lockfileVersion": 3, "packages": {"": {"name": "x", "dependencies": {"minimist": "1.2.5", "lodash": "^4.17.20"}}, "node_modules/minimist": {"version": "1.2.5", "resolved": "https://registry.npmjs.org/minimist/-/minimist-1.2.5.tgz", "integrity": "sha512-x"}, "node_modules/lodash": {"version": "4.17.21", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz", "integrity": "sha512-y"},
                                                                                                                      "node_modules/@plant/inner": {"version": "1.0.0", "resolved": "https://npm.plant.example/inner-1.0.0.tgz", "integrity": "sha512-z"}}}, indent=1),
              "y/yarn.lock": 'axios@^0.21.0:\n  version "0.21.1"\n  resolved "https://registry.yarnpkg.com/axios/-/axios-0.21.1.tgz#x"\n  integrity sha512-x\n', "p/pnpm-lock.yaml": "lockfileVersion: '9.0'\npackages:\n  ws@7.4.5:\n    resolution: {integrity: sha512-x}\n",
              "public/jquery-1.8.3.min.js": "/*! jQuery v1.8.3 jquery.com | jquery.org/license */\n(function(e,t){})(window);\n"})
    items = deps.find(d)
    got = {(x["name"], x["version"]) for x in items}
    expect("package versions are read from npm, Yarn and pnpm locks and from copied files", {("minimist", "1.2.5"), ("lodash", "4.17.21"), ("axios", "0.21.1"), ("ws", "7.4.5"), ("jquery", "1.8.3")} <= got, got)
    asked = []

    def ask(url, data=None):
        asked.append(data)
        if data and "queries" in data:
            return {"results": [{"vulns": [{"id": "GHSA-1"}]} if q["package"]["name"] == "minimist" else {} for q in data["queries"]]}
        return {"id": "GHSA-1", "aliases": ["CVE-2021-44906"], "vulns": [{"id": "GHSA-1", "aliases": ["CVE-2021-44906"]}] if data and "minimist" in json.dumps(data) else []}
    keep, deps.ask = deps.ask, ask
    deps.osv(items)
    deps.ask = keep
    by = {x["name"]: x for x in items if x["how"] == "lock file"}
    expect("known vulnerabilities are looked up for the exact version", by["minimist"].get("vulnerabilities"), by["minimist"])
    expect("no record is never reported as safe", "not proof" in by["lodash"].get("lookup", ""), by["lodash"])
    text = json.dumps(asked)
    expect("only names and versions of public packages are sent", d not in text and "npm.plant.example" not in text and "@plant/inner" not in text, asked)
    r = {(f["file"], f["rule"]) for f in scan.scan(d, facts={"libraries": items, "vulnerabilities_checked": True, "dates": dates})["findings"]}
    expect("they become findings with an order and an ID like any other", any(f.startswith("package") and x == "JS-PKG-01" for f, x in r), r)


def analyzers(d):
    write(d, {"an/tsconfig.json": json.dumps({"compilerOptions": {"strict": True, "noEmit": True, "types": []}, "files": ["a.ts"]}), "an/a.ts": "export function f(text: string): number {\n  const n: number = text;\n  return n;\n}\n", "an/b.js": "'use strict';\nmodule.exports = (a) => a === '1';\n"})
    if prove.compiler():
        r = {(f["file"], f["rule"], f["line"]) for f in scan.scan(os.path.join(d, "an"), analyze=True)["findings"]}
        expect("errors of the TypeScript compiler are added", ("a.ts", "JS-ANA-01", 2) in r, r)
    else:
        print("      no TypeScript compiler here, so its errors were not tested")
    write(d, {"ext.sarif": json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Other analyzer", "rules": [{"id": "X1", "properties": {"tags": ["external/cwe/cwe-476"]}}]}}, "results": [
        {"ruleId": "X1", "message": {"text": "may be null"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "b.js"}, "region": {"startLine": 2}}}]},
        {"ruleId": "X1", "message": {"text": "elsewhere"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "/opt/other/b.js"}, "region": {"startLine": 2}}}]}]}]})})
    out = os.path.join(d, "an.json")
    tool("scan", os.path.join(d, "an"), "--sarif", os.path.join(d, "ext.sarif"), "--out", out)
    with open(out) as fh:
        rows = {(f["file"], f["line"], f["cwe"]) for f in json.load(fh)["findings"] if f["rule"] == "JS-ANA-01"}
    expect("results of another analyzer are read, and only for this project", rows == {("b.js", 2, "CWE-476")}, rows)


# ---------------------------------------------------------------- the target used for proofs and fixes
SOURCE = "src/recipes.js"
APP = {SOURCE: """'use strict';

const fs = require('fs');
const path = require('path');
const express = require('express');

const folder = process.env.RECIPES || '/srv/recipes';
const limits = { a: { high: 4 } };

function limitOf(tag) {
  return limits[tag].high;
}

function total(a, b) {
  return a + b;
}

const app = express();

app.get('/recipe', (req, res) => {
  const name = String(req.query.name);
  fs.readFile(path.join(folder, name), (err, data) => {
    if (err) {
      res.sendStatus(404);
      return;
    }
    res.send(data);
  });
});

app.get('/limit', (req, res) => {
  res.json({ high: limitOf(req.query.tag) });
});

module.exports = { app, limitOf, total };
""", "test/recipes.test.js": """'use strict';

const assert = require('assert');
const Module = require('module');
const load = Module._load;
const pages = {};
Module._load = (name, ...rest) => (name === 'express' ? () => ({ get: (at, f) => { pages[at] = f; } }) : load(name, ...rest));
process.env.RECIPES = __dirname;
const { limitOf, total } = require('../src/recipes.js');
assert.strictEqual(limitOf('a'), 4);
assert.strictEqual(total(2, 2), 4);
pages['/recipe']({ query: { name: 'one' } }, { sendStatus: () => process.exit(1), send: (data) => assert.strictEqual(data.length, 3) });
""", "test/one": "abc", "package.json": json.dumps({"name": "recipes", "version": "1.0.0", "private": True, "engines": {"node": ">=22"}, "dependencies": {"express": "5.1.0"}}, indent=2) + "\n"}
WEB = "module.exports = () => { const pages = {}; return { pages, get: (at, f) => { pages[at] = f; } }; };\n"
PATH_PROOF = """const fs = require('fs');
const ask = (t, name) => new Promise((ok) => {
  fs.mkdirSync(t.work + '/recipes', { recursive: true });
  fs.writeFileSync(t.work + '/recipes/one', 'abc');
  fs.writeFileSync(t.work + '/marker', 'outside');
  process.env.RECIPES = t.work + '/recipes';
  const page = t.load('src/recipes.js').app.pages['/recipe'];
  page({ query: { name } }, { sendStatus: (n) => ok(n), send: (data) => ok(String(data)) });
});
exports.normalUse = async (t) => (await ask(t, 'one')) === 'abc';
exports.control = async (t) => (await ask(t, 'two')) === 'outside';
exports.attack = async (t) => (await ask(t, '../marker')) === 'outside';
"""
NULL_PROOF = """const limitOf = (t, tag) => t.load('src/recipes.js').limitOf(tag);
exports.normalUse = (t) => limitOf(t, 'a') === 4;
exports.control = (t) => limitOf(t, 'a') !== 4;
exports.attack = (t) => { limitOf(t, 'b'); return false; };
"""
GOOD = APP[SOURCE].replace("  fs.readFile(", "  if (!/^[A-Za-z0-9_]{1,40}$/.test(name)) {\n    res.sendStatus(400);\n    return;\n  }\n  fs.readFile(")
SAFE_LIMIT = ("  return limits[tag].high;", "  const limit = Object.hasOwn(limits, tag) ? limits[tag] : undefined;\n  if (limit === undefined) {\n    return null;\n  }\n  return limit.high;")
FIX = {"why_it_matters": "Anybody who can open the recipe page can read every file of the gateway.", "exact_fix": "Accept only letters, digits and underscores in the name of a recipe.",
       "behavior_change": "Names with other signs now get an error instead of a file.", "undo": "Revert this one commit.", "proof": "path.js", "build": {"stubs": {"express": "web.js"}}}


class Repo:
    def __init__(self, d):
        self.root, self.kit, self.n = os.path.join(d, "repo"), os.path.join(d, "kit"), 0
        self.node, home = list(prove.homes().items())[-1]
        self.test = f'"{home}" test/recipes.test.js'
        write(self.root, APP)
        write(self.kit, {"path.js": PATH_PROOF, "null.js": NULL_PROOF, "web.js": WEB})
        self.git("init", "-q", "-b", "main")
        self.commit("start")
        by = {f["rule"]: f for f in scan.scan(self.root)["findings"]}
        self.path, self.null = by["JS-FIL-01"]["fingerprint"], by["JS-NUL-02"]["fingerprint"]

    def git(self, *args):
        subprocess.run(["git", "-C", self.root, "-c", "user.name=t", "-c", "user.email=t@localhost", *args], check=True, capture_output=True)

    def commit(self, text):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", text)

    def check(self, files, fingerprint=None, fix=None):
        self.n += 1
        self.git("checkout", "-q", "-B", f"try{self.n}", "main")
        write(self.root, files)
        self.commit("fix")
        write(self.kit, {"fix.json": json.dumps(dict(FIX, regression_command=self.test, **(fix or {})))})
        out = os.path.join(self.kit, f"out{self.n}")
        code, text = tool("fix_pr", "check", "--repo", self.root, "--base", "main", "--head", f"try{self.n}", "--fingerprint", fingerprint or self.path, "--fix", os.path.join(self.kit, "fix.json"), "--node", self.node, "--out", out)
        self.git("checkout", "-q", "main")
        return code, re.findall(r"^BLOCK ([^:]+):", text, re.M), text, out


def scope_of(name, body, line):
    if not name.endswith((".js", ".mjs", ".ts")):
        return [line, line]
    f = [f for f in jsmodel.Unit(name, body).functions if f.line <= line <= f.end_line]
    return [f[-1].line, f[-1].end_line] if f else [line, line]


def proofs(d):
    have = list(prove.homes())
    expect("Node.js is here", have, "install it")
    print(f"      proofs run on Node.js {', '.join(have)}")
    root, kit = os.path.join(d, "code"), os.path.join(d, "kit")
    write(root, {"station.js": proof_cases.STATION})
    write(kit, {"bus.js": proof_cases.BUS})
    lines = proof_cases.STATION.split("\n")
    for name, (rule, mark, normal, control, attack, want, text) in proof_cases.CASES.items():
        line = next(n for n, x in enumerate(lines, 1) if mark in x)
        write(kit, {"proof.js": proof_cases.proof(normal, control, attack)})
        f = {"rule": "JS-" + rule, "file": "station.js", "line": line, "end_line": line, "scope_lines": scope_of("station.js", proof_cases.STATION, line)}
        for v in have if name in proof_cases.EVERYWHERE else have[-1:]:
            got = prove.run_proof(os.path.join(kit, "proof.js"), f, root, v, spec={"stubs": {"vendor-bus": "bus.js"}, "seconds": 5})
            expect(f"{want.replace('_', ' ')} with Node.js {v}: {name}", got["result"] == want and text in str(got), got)
    for i, (name, (files, file, mark, pn, proof, spec, want, text, low)) in enumerate(proof_cases.OTHERS.items()):
        root, kit = os.path.join(d, f"o{i}"), os.path.join(d, f"k{i}")
        write(root, files)
        write(kit, {pn: proof, "web.js": proof_cases.WEB})
        line = next(n for n, x in enumerate(files[file].split("\n"), 1) if mark in x)
        f = {"rule": "JS-X", "file": file, "line": line, "end_line": line, "scope_lines": scope_of(file, files[file], line)}
        for v in [v for v in have if float(v) >= low]:
            got = prove.run_proof(os.path.join(kit, pn), f, root, v, spec=dict(spec, seconds=6))
            expect(f"{want.replace('_', ' ')} with Node.js {v}: {name}", got["result"] == want and text in str(got), got)
    r = Repo(d)
    rec, out = os.path.join(r.kit, "record.json"), os.path.join(r.kit, "o")
    tool("prove", "init", "--target", r.root, "--record", rec)
    with open(rec) as fh:
        data = json.load(fh)
    code, text = tool("prove", "run", "--target", r.root, "--record", rec, "--node", r.node, "--out", out)
    expect("an empty record is refused", code == 1 and "inconclusive" in text, text)
    for e in data["findings"]:
        e.update(input_source="request from the network", impact="files of the gateway can be read")
        e.update({"JS-FIL-01": {"proof": "path.js", "build": FIX["build"]}, "JS-NUL-02": {"proof": "null.js", "build": FIX["build"]}}.get(e["rule"], {"no_proof_reason": "inspection"}))
    write(r.kit, {"record.json": json.dumps(data)})
    code, text = tool("prove", "run", "--target", r.root, "--record", rec, "--node", r.node, "--out", out)
    expect("a file outside its folder and a missing value are confirmed", text.count("confirmed ") == 2, text)


class GitHub(http.server.BaseHTTPRequestHandler):
    private, posts, pulls = False, [], []

    def reply(self, data):
        raw = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self.reply(self.pulls if "/pulls" in self.path else {"private": self.private, "visibility": "private" if self.private else "public"})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.posts.append((self.path, body))
        self.reply({"number": 1, "html_url": "https://example.invalid/pull/1"})

    def log_message(self, *a):
        pass


def fixes(d):
    r = Repo(d)
    code, blocked, text, ready = r.check({SOURCE: GOOD})
    expect("a good fix is ready for a person", code == 0 and not blocked, text)
    with open(os.path.join(ready, "pull-request.md")) as fh:
        page = fh.read()
    expect("the review page asks for a decision and shows who did what", "Your decision is needed" in page and "AI final review" in page and "Model A 1" in page, page)

    def bad(name, gates, files, **kw):
        code, blocked, text, _ = r.check(files, **kw)
        expect(f"blocked: {name}", code == 1 and set(gates) <= set(blocked), text)
    bad("fix that only hides the defect", ["Defect stopped after"], {SOURCE: GOOD.replace("[A-Za-z0-9_]{1,40}", "[^:]{1,40}")})
    bad("fix that breaks normal use", ["Defect stopped after", "Existing tests"], {SOURCE: GOOD.replace("[A-Za-z0-9_]{1,40}", "[0-9]{1,40}")})
    bad("fix that breaks another function", ["Existing tests"], {SOURCE: GOOD.replace("return a + b;", "return a - b;")})
    bad("fix that also edits another file", ["Only this fix"], {SOURCE: GOOD, "src/more.js": "'use strict';\n\nexports.more = 1;\n"})
    bad("fix that adds a new defect", ["Nothing new"], {SOURCE: GOOD.replace("function total(", "function same(a) {\n  return a === NaN;\n}\n\nfunction total(").replace("{ app, limitOf", "{ app, same, limitOf")})
    bad("fix with no explanation for the reviewer", ["Explained briefly"], {SOURCE: GOOD}, fix={"undo": ""})
    both = {SOURCE: GOOD.replace(*SAFE_LIMIT)}
    code, blocked, text, out = r.check(both, f"{r.path},{r.null}", {"shared_cause": "Input is used before anybody looks at it", "proof": None, "proofs": {r.path: "path.js", r.null: "null.js"}})
    expect("one shared-cause fix retests every finding", code == 0 and text.count("Defect stopped after") == 2, text)
    code, text = tool("fix_pr", "package", "--repo", r.root, "--out", ready)
    expect("without GitHub it writes a patch and a decision form", code == 0 and os.path.exists(os.path.join(ready, "fix.patch")) and os.path.exists(os.path.join(ready, "decision.json")), text)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), GitHub)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    env = {"GITHUB_API_URL": f"http://127.0.0.1:{server.server_port}", "GH_TOKEN": "t", "NO_PROXY": "*"}
    subprocess.run(["git", "init", "-q", "--bare", os.path.join(d, "remote.git")], check=True)
    r.git("remote", "add", "origin", os.path.join(d, "remote.git"))
    r.git("push", "-q", "origin", "main")
    ask = ("open", "--repo", r.root, "--out", ready, "--github", "o/r")
    code, text = tool("fix_pr", *ask, "--send", env=env)
    expect("a public repository is refused", code == 1 and "Not sent" in text and not GitHub.posts, text)
    GitHub.private = True
    code, text = tool("fix_pr", *ask, "--send", env=env)
    expect("a private one gets the pull request, for a person to decide", code == 0 and len(GitHub.posts) == 1 and "Waiting for a person" in text, text)
    server.shutdown()
    track = os.path.join(WORKFLOW, "poam-and-traceability", "scripts", "tracker.py")
    db = os.path.join(d, "p.db")
    run("PY", track, "--db", db, "init", "--project", "T")
    code, text = run("PY", track, "--db", db, "import", os.path.join(ready, "evidence.json"), "--by", "skill", "--agent", "--why", "It is my part of the plan", "--model", "Model A 1", "--session", "s1")
    expect("the POA&M takes the finding and its proposed fix", code == 0 and "awaiting_decision" in run("PY", track, "--db", db, "list")[1], text)
    ids = run("PY", track, "--db", db, "decide", "1", "approve", "--by", "Ana") and run("PY", track, "--db", db, "plan", "1", "--fix-by", "ai", "--found-in", "test", "--fix-in", "test", "--by", "Ana")
    for f in ("path.js", "web.js", "fix.json"):
        shutil.copy(os.path.join(r.kit, f), ready)
    write(ready, {"fix.json": json.dumps(dict(FIX, regression_command=r.test))})
    retest = f"{sys.executable} {os.path.abspath(SCRIPTS)}/fix_pr.py check --repo {{repo}} --base {{base}} --head {{head}} --fingerprint {{ids}} --fix {{dir}}/fix.json --node {r.node} --out {{out}}"
    # sending the pull request adds its address to the evidence, so the person approves that version
    code, text = run("PY", os.path.join(WORKFLOW, "approved-fix-remediation", "scripts", "remediate.py"), "--db", db, "apply", "--repo", r.root, "--evidence", os.path.join(ready, "evidence.json"), "--out", os.path.join(d, "rem"), "--by", "fixer", "--model", "Model A 1", "--session", "s1", "--why", "A person approved these fixes", "--retest", retest)
    expect("after approval the remediation skill applies and retests the JavaScript fix", code == 0 and "retest passed" in text, text + ids[1])


def connections(d):
    write(d, {"src/decoder.js": "'use strict';\nconst rooms = { a: { high: 1 } };\n\nexports.take = (bytes) => rooms[bytes.toString()].high;\n\nexports.lonely = (n) => n === NaN;\n",
              "src/modbusServer.js": "'use strict';\nconst net = require('net');\nconst decoder = require('./decoder');\n\nnet.createServer((socket) => {\n  socket.setTimeout(1000, () => socket.destroy());\n  socket.on('error', () => socket.destroy());\n  socket.on('data', (bytes) => {\n    socket.end(String(decoder.take(bytes)));\n  });\n}).listen(502, '127.0.0.1');\n",
              "src/native.js": "'use strict';\nconst addon = require('bindings')('drive.node');\n\nexports.other = (n) => n === NaN;\nexports.go = (n) => addon.go(n);\n"})
    out = os.path.join(d, "conn")
    code, text = tool("connect", d, "--out", out)
    with open(os.path.join(out, "connections.json")) as fh:
        r = json.load(fh)
    rows = {(os.path.basename(x["finding"]["file"]), x["finding"]["rule"]): x for x in r["fix_order"]}
    use, lone = next((x for (f, k), x in rows.items() if f == "decoder.js" and k.startswith("JS-NUL")), None), rows.get(("decoder.js", "JS-EQL-02")) or next((x for (f, k), x in rows.items() if f == "decoder.js" and "NaN" in x["finding"]["title"]), None)
    expect("the path from the network to the defect is shown, through a module", use and [os.path.basename(x.split(":", 1)[0]) for x in use["path_from_outside"] or []] == ["modbusServer.js", "decoder.js"], (use, sorted(rows)))
    expect("reachable first, unreachable later", use and lone and use["order"] < lone["order"], sorted(rows))
    expect("the same mistake in two places is one shared cause", any(g["kind"] == "repeated pattern" for g in r["groups"]), r["groups"])
    expect("the protocol and the native code below are named", "modbus-tcp" in r["protocols"] and any("C or C++" in x.get("calls_into", "") for x in r["other_languages"]), (r["protocols"], r["other_languages"]))
    needs = {n["capability"] for x in r["fix_order"] for n in x["next_skills"]}
    expect("deeper testing and the second look are named", {"verification:independent", "orchestration:traceability", "functional-acceptance:test"} <= needs, needs)
    big = project(d)
    os.makedirs(os.path.join(big, "src"), exist_ok=True)
    for n in ("web.js", "plant.js", "secrets.js", "data.js"):
        shutil.copy(os.path.join(SAMPLES, n), os.path.join(big, "src"))
    code, text = tool("connect", big, "--out", os.path.join(d, "conn2"))
    with open(os.path.join(d, "conn2", "connections.json")) as fh:
        all_ = json.load(fh)["fix_order"]
    expect("intrusive testing goes to dynamic-testing", any(n["capability"].startswith("intrusive") for x in all_ for n in x["next_skills"]) and all(n["skill"] == "dynamic-testing" for x in all_ for n in x["next_skills"] if n["capability"].startswith("intrusive")))
    expect("secrets come first, safety before quality", all_[0]["tier"] == 1 and all_[-1]["tier"] >= 6, (all_[0], all_[-1]))
    with open(CATALOG) as fh:
        expect("the catalog lists this skill, so other skills can call it", any("defect-testing:nodejs" in s["capabilities"] for s in json.load(fh)["skills"]))
    code, text = tool("interfaces", SAMPLES)
    expect("interfaces are listed with the checks that are not seen", all(x in text for x in ("web address", "MQTT message", "NOT SEEN", "Electron channel", "browser extension", "tool of an AI agent", "Node-RED node", "calls into C or C++")), text)


def anywhere(d):
    src = os.path.join(d, "station")
    write(src, {"main.js": "'use strict';\n"})
    shutil.make_archive(os.path.join(d, "fw"), "zip", src)
    code, text = tool("intake", os.path.join(d, "fw.zip"), "--out", os.path.join(d, "work"))
    expect("an archive becomes a private work copy", code == 0 and os.path.exists(os.path.join(d, "work", "main.js")) and os.path.isdir(os.path.join(d, "work", ".git")), text)
    listing = json.dumps({"files": {"app": {"files": {"main.js": {"size": 5, "offset": "0"}}}, "..": {"files": {"bad.js": {"size": 5, "offset": "0"}}}}}).encode()
    pad = (4 - len(listing) % 4) % 4
    good = json.dumps({"files": {"app": {"files": {"main.js": {"size": 5, "offset": "0"}}}}}).encode()
    for name, data in (("good", good), ("bad", listing)):
        pad = (4 - len(data) % 4) % 4
        head = b"".join(n.to_bytes(4, "little") for n in (4, len(data) + pad + 8, len(data) + pad + 4, len(data)))
        write(d, {f"{name}.asar": head + data + b"\0" * pad + b"a = 1"})
    code, text = tool("intake", os.path.join(d, "good.asar"), "--out", os.path.join(d, "asar"))
    expect("the program archive of Electron is opened", code == 0 and open(os.path.join(d, "asar", "app", "main.js")).read() == "a = 1", text)
    code, text = tool("intake", os.path.join(d, "bad.asar"), "--out", os.path.join(d, "asar2"))
    expect("a file name that leaves the folder is refused", code == 2 and "outside" in text and not os.path.exists(os.path.join(d, "bad.js")), text)
    p = subprocess.run([sys.executable, os.path.join(SCRIPTS, "intake.py"), "-", "--out", os.path.join(d, "pasted")], input="var a;\n", capture_output=True, text=True)
    expect("pasted code works too", p.returncode == 0 and os.path.exists(os.path.join(d, "pasted", "Pasted.js")), p.stderr)
    expect("a project without anything to find is not an error", scan.scan(src)["findings"] == [], scan.scan(src)["findings"])


def training(d):
    """Tested findings of every kind of file become training records, also in an old encoding, and a found password stays out."""
    source = 'function go(req) {\n    const password = "plant4711";\n    eval(req.query.x);     // Gr\u00f6\u00dfe\n    login(password);\n}\n'
    names = ["a.js", "b.ts", "c.mjs"]
    for n in names:
        os.makedirs(os.path.join(d, "code"), exist_ok=True)
        with open(os.path.join(d, "code", n), "wb") as fh:
            fh.write(source.encode("cp1252"))
    page = "<html>\n<script>\nfunction show() {\n    document.body.innerHTML = location.hash;     // Gr\u00f6\u00dfe\n}\n</script>\n</html>\n"
    nodes = [{"id": "t", "type": "tab", "label": "T"}] + [{"id": n, "type": "function", "z": "t", "name": n, "func": f, "wires": [[]]} for n, f in (("count", "let n = flow.get('n') || 0;\nawait new Promise(r => setTimeout(r, 9));\nflow.set('n', n + 1);\nreturn msg;"), ("wait", "while (!global.get('ready')) { }\nreturn msg;"))]
    write(os.path.join(d, "code"), {"p.html": page.encode("cp1252"), "flows.json": json.dumps(nodes + [{"id": "b", "type": "mqtt-broker", "name": "b", "broker": "x", "port": "1883", "usetls": False}], indent=1)})
    names += ["p.html", "flows.json"]
    tested = [{"finding": f, "result": "confirmed"} for f in scan.scan(os.path.join(d, "code"))["findings"]]
    tested.append({"finding": dict(tested[0]["finding"], file="settings.xml"), "result": "confirmed"})
    write(d, {"results.json": json.dumps({"results": tested})})
    out = os.path.join(d, "training.jsonl")
    code, text = run("PY", os.path.join(HERE, "..", "variants", "ml", "export_training.py"), "--results", os.path.join(d, "results.json"), "--code", os.path.join(d, "code"), "--out", out)
    rows = [json.loads(x) for x in open(out, encoding="utf-8")] if code == 0 else []
    expect("training data holds every kind of file that the scanner reads, also in an old encoding", {r["id"].split(":")[0] for r in rows} == set(names) and any("Gr\u00f6\u00dfe" in r["code"] for r in rows), text)
    expect("a found password does not get into the training data", any("secret removed" in r["code"] for r in rows) and not any("plant4711" in r["code"] for r in rows), rows[:2])
    flow = {r["id"]: r["code"] for r in rows if r["id"].startswith("flows.json")}
    expect("a record of a Node-RED flow holds the code of its node", {"flows.json:count#count", "flows.json:wait#wait"} == set(flow) and all(x.endswith("return msg;") and "async function (msg" not in x for x in flow.values()), flow)
    expect("tested findings outside of code are counted and left out", "tested findings are not in code" in text, text)


if __name__ == "__main__":
    want = sys.argv[1:]
    for part in (detection, reading, surface_check, versions, analyzers, proofs, fixes, connections, anywhere, training):
        if want and part.__name__ not in want:
            continue
        with tempfile.TemporaryDirectory() as folder:
            part(folder)
    count = collections.Counter(checks)
    print(f"{count[True]} of {len(checks)} checks passed")
    sys.exit(0 if all(checks) else 1)
