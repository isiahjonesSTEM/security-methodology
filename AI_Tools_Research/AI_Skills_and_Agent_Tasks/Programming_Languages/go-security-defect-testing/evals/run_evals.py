#!/usr/bin/env python3
"""Test the skill's own tools: detection on labeled samples, compiled programs, old versions, proofs, fixes and the hand over.

  python3 evals/run_evals.py          needs git and Go 1.18 or later; every version of Go found (see GO_VERSIONS) is used for the proofs

Everything runs in temporary folders on this machine. GitHub and the module services are replaced by stand-ins.
"""
import collections
import contextlib
import datetime as dt
import http.server
import io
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
import binaries     # noqa: E402
import deps         # noqa: E402
import gomarks      # noqa: E402
import gomodel      # noqa: E402
import gosdk        # noqa: E402
import labels       # noqa: E402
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
def detection(d):
    want_all, hit_all, extra_all, covered = 0, 0, 0, set()

    def count(want, got):
        nonlocal want_all, hit_all, extra_all, covered
        want_all, hit_all, extra_all = want_all + len(want), hit_all + len(want & got), extra_all + len(got - want)
        covered |= {x[-1] for x in want}
        return want == got, f"missed {sorted(want - got)} extra {sorted(got - want)}"
    for name in sorted(n for n in os.listdir(SAMPLES) if n.endswith(".go")):
        path = os.path.join(d, name[:-3], name)
        labels.without(os.path.join(SAMPLES, name), path)
        want = labels.labels(os.path.join(SAMPLES, name))
        expect(f"{name}: " + ("every planted defect found, nothing else reported" if want else "correct code, nothing reported"), *count(want, {(n, r) for _, n, r in found(path)}))
    for folder, text in (("old_project", "old modules, settings, start files, containers and pipelines are found"), ("gopath_project", "a project from the time before modules is found"), ("plain_project", "a project with nothing wrong is not reported")):
        here = os.path.join(d, folder)
        want = labels.project(os.path.join(SAMPLES, folder), here)
        expect(text, *count(want, found(here)))
    print(f"      labeled defects {want_all}, found {hit_all}, missed {want_all - hit_all}, false alarms {extra_all}; precision {hit_all / max(1, hit_all + extra_all):.0%}, recall {hit_all / want_all:.0%}")
    covered |= {f"GO-BIN-{n:02d}" for n in range(1, 6)} | {"GO-BLD-08", "GO-PKG-01", "GO-QLT-02", "GO-ANA-01"}      # these are tested below
    missing = set(rules.RULES) - covered
    expect("every check has at least one test", not missing, missing)
    have = gosdk.newest(24)
    if have:
        with open(os.path.join(SAMPLES, "clean.go"), encoding="utf-8") as fh:
            body = fh.read()
        if not re.search(r'"[a-z]+\.[a-z]+/', body):
            write(d, {"build/clean.go": body, "build/go.mod": "module clean.example\n\ngo 1.24\n"})
            p = gosdk.call([gosdk.tool(have), "vet", "."], os.path.join(d, "build"), have, 600)
            expect(f"the correct sample is real Go, and go vet {have[0]} has nothing to say about it", p.returncode == 0, p.stderr)
    for name, page in (("checks.md", rules.page), ("coding-standards.md", rules.standards)):
        with open(os.path.join(HERE, "..", "references", name), encoding="utf-8") as fh:
            expect(f"{name} matches the rules in the code", fh.read() == page())
    bad = 'package a\n\nimport (\n\t"net/http"\n\t"os/exec"\n)\n\nfunc F(w http.ResponseWriter, r *http.Request) error {\n\treturn exec.Command("sh", "-c", r.FormValue("c")).Run()\n}\n'
    write(d, {"a/a.go": bad})
    ids = lambda: {f["fingerprint"] for f in scan.scan(os.path.join(d, "a"))["findings"] if f["rule"] == "GO-CMD-01"}
    one = ids()
    write(d, {"a/a.go": bad.replace("import (", "// moved\n\nimport (")})
    expect("a finding keeps its ID when lines move", one and one == ids(), one)
    fp = next(iter(one), "")
    entry = {"fingerprint": fp, "decision": "accepted_risk", "reason": "r", "approved_by": "p", "approved_on": "2026-01-01", "expires": "2026-02-01"}
    states = [next((f for f in scan.scan(os.path.join(d, "a"), {fp: entry}, dt.date(2026, m, 15))["findings"] if f["fingerprint"] == fp), {}).get("status") for m in (1, 3)]
    expect("an accepted risk opens again when its date passes", states == ["accepted_risk", "open"], states)
    write(d, {"b/b.go": "package b\n\n" + "".join(f"func f{i}() int {{\n\treturn {i}\n}}\n\n" for i in range(900))})
    expect("a very long file is reported", any(r == "GO-QLT-02" for _, _, r in found(os.path.join(d, "b"))))


def reading(d):
    u = gomodel.parse("x.go", '''//go:build linux && !tinygo

package x

import (
	. "fmt"
	m "math"
	_ "embed"
)

type (
	Number interface{ ~int | ~float64; String() string }
	Tree[K comparable, V any] struct {
		left, right *Tree[K, V]
		sync.Mutex  `json:"-"`
		*Node
		f func(a, b int, more ...string) (n int, err error)
	}
	A = map[string][]chan<- (<-chan struct{ x, y [2 << 3]byte })
)

const (
	a, b = iota, 1i << 2
	c, _
	d    = 0x1p-2 + 0b1_0 + 0o17 + 'x' + '\\u00e9'
)

func Map[T, U any](in []T, f func(T) U) []U { return nil }

func (t *Tree[K, V]) Walk(yield func(K, V) bool) {
outer:
	for i, v := range []int{1, 2: 3} {
		switch x := any(v).(type) {
		case int, *Tree[int, []string]:
			if v, ok := x.(int); ok && v > 0 || !ok { continue outer }
		case nil:
			break outer
		default:
			goto done
		}
		select {
		case ch <- i:
		case v, ok := <-ch: _, _ = v, ok
		default:
		}
	}
	for range 10 { defer func() { recover() }() }
	for t.f = nil; ; { }
done:
	x, y := Map[int, string](nil, nil), (*Tree[int, int])(nil)
	z := struct{ a int }{a: 1}.a &^ 3
	if s := (T{1, 2}); s == (T{}) { go func(int) {}(z) }
	_ = x[1:2:3]; y.left.right = new(Tree[int, int]); p := &[]T{{1, 2}, {}}
	*p, m.Pi = nil, `raw "text"`
	var _ func() = func() {}
}
''')
    names = {f.scope for f in u.funcs}
    expect("Go up to version 1.27 is read: generics, iterators, type switches, labels, select, raw text and numbers of every kind", not u.problems and {"Map", "Tree.Walk", "Tree.Walk.func1"} <= names, (u.problems, names))
    old = gomodel.parse("y.go", 'package main\nimport "fmt"\nfunc main() { x := []int{1,2,3}; for i := range x { fmt.Println(i) }; var e error; if e, ok := e.(interface{Timeout() bool}); ok { _ = e } }\n')
    expect("Go of 2012 is read", not old.problems and [f.name for f in old.funcs] == ["main"], old.problems)
    keep = {"in/go.mod": "module in.example\n\ngo 1.24\n", "in/web/web.go": 'package web\n\nimport (\n\t"net/http"\n\n\t"in.example/store"\n)\n\ntype request struct {\n\tName string\n}\n\n// Show answers a request.\nfunc Show(s *store.Store) http.HandlerFunc {\n\treturn func(w http.ResponseWriter, r *http.Request) {\n\t\tq := request{Name: r.URL.Query().Get("n")}\n\t\tb, err := s.Open(q.Name)\n\t\tif err != nil {\n\t\t\thttp.Error(w, "no", http.StatusNotFound)\n\t\t\treturn\n\t\t}\n\t\t_, _ = w.Write(b)\n\t}\n}\n',
            "in/store/store.go": 'package store\n\nimport (\n\t"os"\n\t"path/filepath"\n)\n\n// Store keeps recipes.\ntype Store struct {\n\tDir string\n}\n\n// Open reads one.\nfunc (s *Store) Open(name string) ([]byte, error) {\n\treturn os.ReadFile(filepath.Join(s.Dir, name))\n}\n'}
    write(d, keep)
    expect("outside data is followed through a struct and a method into another package", ("in/store/store.go", 15, "GO-FIL-01") in found(d), found(d))
    write(d, {"in/store/store.go": keep["in/store/store.go"].replace("\treturn os.", '\tif !filepath.IsLocal(name) {\n\t\treturn nil, os.ErrNotExist\n\t}\n\treturn os.')})
    expect("a check of the name clears it", not any(r == "GO-FIL-01" for _, _, r in found(d)), found(d))
    write(d, {"b.c": "int main() { return 0; }\n", "c/c.go": b"\0\0\0\1binary", "old/d.go": "package old\n\n// Gr\u00f6\u00dfe\n".encode("cp1252"), "half/h.go": "package half\n\nfunc A() {\n\tx = = 1\n}\n\nfunc B() {}\n"})
    r = scan.scan(d)
    odd = {x["file"]: x["reason"] for x in r["not_scanned"]}
    expect("C source is sent on to its own skill", "defect-testing:c" in odd.get("b.c", ""), odd)
    expect("binary content and half read files are reported, and old character sets are read", "c/c.go" in odd and "half/h.go" in odd and "old/d.go" not in odd, odd)
    write(d, {"in/store/store_test.go": 'package store\n\nimport (\n\t"net/http"\n\t"os/exec"\n)\n\nfunc start(r *http.Request) error {\n\treturn exec.Command("sh", "-c", r.FormValue("c")).Run()\n}\n', "in/made/made.go": '// Code generated by a tool. DO NOT EDIT.\n\npackage made\n\nimport "os"\n\nfunc F() {\n\tos.Remove("a")\n}\n'})
    expect("test code is left out and said so, unless it is asked for", not any("store_test" in f for f, _, _ in found(d)) and scan.scan(d)["tests_left_out"] == ["in/store/store_test.go"] and any("store_test" in f for f, _, _ in found(d, tests=True)), found(d))
    expect("code made by a program is named, and its quality is not reported", scan.scan(d)["generated"] == ["in/made/made.go"] and not any("made.go" in f for f, _, _ in found(d)))
    with open(os.path.join(SAMPLES, "clean_plant.go"), encoding="utf-8") as fh:
        source = fh.read()
    text, lines = gomarks.marked("clean_plant.go", source)
    expect("a copy with marks keeps its lines and can be read", text.count("\n") == source.count("\n") and len(lines) > 50 and not gomodel.parse("m.go", text).problems, len(lines))


def surface_check(d):
    code, out = tool("surface", "--self-check")
    expect("every keyword, package, name and setting of every Go on this machine is classified", code == 0 and "compared, 0 not classified" in out, out)
    import surface
    keep = surface.NAMES
    with open(keep, encoding="utf-8") as fh:
        body = fh.read()
    surface.NAMES = os.path.join(d, "t.txt")
    with open(surface.NAMES, "w", encoding="utf-8") as fh:
        fh.write(body.replace("func RemoveAll(string) error", "func Gone(string) error"))
    with contextlib.redirect_stdout(io.StringIO()) as text:
        code = surface.self_check()
    surface.NAMES = keep
    expect("a function missing from the list is noticed", code == 1 and "os.RemoveAll" in text.getvalue(), text.getvalue()[-300:])
    code, out = tool("surface", SAMPLES)
    expect("the surface of a project is listed, with plant modules and settings", code == 0 and all(x in out for x in ("net/http", "github.com/robinson/gos7", "//go:embed", "GODEBUG tls10server", "needs Go 1.")), out)


# ---------------------------------------------------------------- old and new versions, modules, compiled programs
def versions(d):
    dates, day = deps.load_dates(), "2026-12-30"
    states = {v: deps.go_support(v, dates, day)[2] for v in ("1.4", "1.11", "1.17.13", "1.20", "1.24.13", "1.25", "1.26.12", "1.27.5")}
    expect("old and current versions of Go are told apart", states == {"1.4": True, "1.11": True, "1.17.13": True, "1.20": True, "1.24.13": True, "1.25": True, "1.26.12": False, "1.27.5": False}, states)
    write(d, {"a/go.mod": "module a.example\n\ngo 1.20\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.6.0\n\tgithub.com/goburrow/modbus v0.1.0 // indirect\n)\n\nreplace github.com/goburrow/modbus => github.com/other/modbus v0.2.0\n",
              "b/Gopkg.lock": '[[projects]]\n  name = "github.com/eclipse/paho.mqtt.golang"\n  version = "v1.1.1"\n', "c/glide.lock": "imports:\n- name: github.com/gosnmp/gosnmp\n  version: 0123456789abcdef\n", "d/Makefile": "tools:\n\tgo install github.com/example/tool@v1.2.3\n",
              "e/Godeps/Godeps.json": json.dumps({"ImportPath": "e", "Deps": [{"ImportPath": "github.com/tarm/serial", "Comment": "v1.0.0", "Rev": "0"}]}, indent=1)})
    items = deps.find(d)
    got = {(x["name"], x["version"]) for x in items}
    want = {("github.com/gin-gonic/gin", "v1.6.0"), ("github.com/other/modbus", "v0.2.0"), ("github.com/eclipse/paho.mqtt.golang", "v1.1.1"), ("github.com/gosnmp/gosnmp", "0123456789abcdef"), ("github.com/example/tool", "v1.2.3"), ("github.com/tarm/serial", "v1.0.0"), ("stdlib", "1.20")}
    expect("module versions are read from go.mod and from the tools before it", want <= got, got)
    asked = []

    def ask(url, data=None):
        asked.append((url, data))
        name = data["package"]["name"] if data else ""
        return {"vulns": [{"id": "GO-2020-0001", "aliases": ["CVE-2020-0001"], "affected": [{"package": {"name": name}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.6.2"}]}]}]}]} if name.endswith("/gin") else {}
    keep, deps.ask = deps.ask, ask
    deps.osv(items)
    deps.ask = keep
    by = {x["name"]: x for x in items}
    expect("known vulnerabilities are looked up for the exact version, with the version that repairs them", by["github.com/gin-gonic/gin"].get("vulnerabilities") == ["CVE-2020-0001"] and by["github.com/gin-gonic/gin"]["fixed_in"] == "1.6.2", by["github.com/gin-gonic/gin"])
    expect("no record is never reported as safe", "not proof" in by["github.com/tarm/serial"].get("lookup", ""), by["github.com/tarm/serial"])
    expect("only names and versions are sent", d not in json.dumps(asked) and all(set(a[1]) <= {"package", "version", "page_token"} for a in asked), asked)
    r = {(f["file"], f["rule"]) for f in scan.scan(d, facts={"libraries": items, "vulnerabilities_checked": True, "dates": dates})["findings"]}
    expect("they become findings with an order and an ID like any other", ("a/go.mod", "GO-PKG-01") in r and any(x == "GO-OLD-01" for _, x in r), r)


def compiled(d):
    have = gosdk.newest(18)
    expect("a Go of version 1.18 or later is here", have, "install one")
    if not have:
        return
    main = 'package main\n\nimport "fmt"\n\nfunc main() { fmt.Println("station") }\n'
    write(d, {"src/go.mod": "module agent.example\n\ngo 1.18\n", "src/main.go": main, "app/note.txt": "x"})
    app = os.path.join(d, "app")
    p = gosdk.call([gosdk.tool(have), "build", "-gcflags=-trimpath=" + os.path.realpath(os.path.join(d, "src")) + "=>/home/ana/station", "-o", os.path.join(app, "agent"), "."], os.path.join(d, "src"), have, 600)
    q = gosdk.call([gosdk.tool(have), "build", "-trimpath", "-o", os.path.join(app, "agent.arm"), "."], os.path.join(d, "src"), have, 600, GOOS="linux", GOARCH="arm")
    w = gosdk.call([gosdk.tool(have), "build", "-tags", "debug", "-o", os.path.join(app, "agent.exe"), "."], os.path.join(d, "src"), have, 600, GOOS="windows", GOARCH="amd64")
    expect("three small programs are built for the test", not p.returncode and not q.returncode and not w.returncode, (p.stderr, q.stderr, w.stderr))
    said = {n: binaries.read(os.path.join(app, n)) for n in ("agent", "agent.arm", "agent.exe")}
    expect("version, module and settings are read from programs for three systems, without running them", all(x and x["go"].endswith(have[0]) and x["path"] == "agent.example" for x in said.values()), said)
    items = deps.find(app)
    for x in items:
        x["vulnerabilities"], x["fixed_in"] = ["CVE-0000-0000"], "9.9.9"
    with open(os.path.join(app, "agent"), "rb") as fh:
        raw = fh.read()
    write(app, {"half.bin": raw[:len(raw) // 2]})
    by = collections.defaultdict(set)
    for f in scan.scan(app, facts={"libraries": items, "vulnerabilities_checked": True, "dates": deps.load_dates()})["findings"]:
        by[f["rule"]].add((f["file"], f["note"]))
    files = lambda rule: {f for f, _ in by[rule]}
    expect("a known weak version, a debug build and folders of the build computer are reported", "agent" in files("GO-BIN-02") and "agent.exe" in files("GO-BIN-04") and "agent" in files("GO-BLD-08") and "agent.arm" not in files("GO-BLD-08"), dict(by))
    old = [r for r in gosdk.roots() if r[1] in (13, 16)]
    if old:
        p = gosdk.call([gosdk.tool(old[0]), "build", "-o", os.path.join(app, "old"), "main.go"], os.path.join(d, "src"), old[0], 600, GO111MODULE="off")
        r = scan.scan(app, facts={"libraries": deps.find(app), "dates": deps.load_dates()})["findings"]
        expect(f"a program made with Go {old[0][0]} is found, and that nobody can say what is in it", p.returncode == 0 and {"GO-BIN-01"} <= {f["rule"] for f in r if f["file"] == "old"}, [f for f in r if f["file"] == "old"])
    write(d, {"an/go.mod": "module an.example\n\ngo 1.18\n", "an/a.go": 'package an\n\nimport "fmt"\n\n// F prints.\nfunc F(a int) int {\n\tfmt.Printf("%s", a)\n\treturn a\n}\n\n// G does nothing.\nfunc G(s string) int {\n\ts = s\n\treturn 1\n}\n'})
    got = scan.scan(os.path.join(d, "an"), analyze=True)
    expect("go vet and the other analyzers are asked, and one that agrees is noted on the finding", got["analyzers"] and any(f.get("also") for f in got["findings"]), (got["analyzers"], [(f["rule"], f["line"], f.get("also")) for f in got["findings"]]))
    write(d, {"an/ext.sarif": json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Other analyzer", "rules": [{"id": "X1", "properties": {"tags": ["external/cwe/cwe-476"]}}]}}, "results": [
        {"ruleId": "X1", "message": {"text": "may be nil"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.go"}, "region": {"startLine": 8}}}]},
        {"ruleId": "X1", "message": {"text": "elsewhere"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "/opt/other/b.go"}, "region": {"startLine": 3}}}]}]}]})})
    out = os.path.join(d, "an.json")
    tool("scan", os.path.join(d, "an"), "--sarif", os.path.join(d, "an/ext.sarif"), "--out", out)
    with open(out) as fh:
        rows = {(f["line"], f["cwe"]) for f in json.load(fh)["findings"] if f["rule"] == "GO-ANA-01"}
    expect("results of another analyzer are read, and only for this project", rows == {(8, "CWE-476")}, rows)


# ---------------------------------------------------------------- the target used for proofs and fixes
APP = {
    "go.mod": "module plant.example/recipes\n\ngo 1.18\n",
    "store/store.go": '''package store

import (
	"net/http"
	"os"
	"path/filepath"
)

// Store keeps the recipes of a line.
type Store struct {
	Folder string
	Units  map[string]*Unit
}

// Unit belongs to a tag.
type Unit struct {
	Name string
}

// Recipe answers with one recipe.
func (s *Store) Recipe(w http.ResponseWriter, r *http.Request) {
	b, err := os.ReadFile(filepath.Join(s.Folder, r.URL.Query().Get("name")))
	if err != nil {
		http.Error(w, "no such recipe", http.StatusNotFound)
		return
	}
	_, _ = w.Write(b)
}

// UnitName answers with the unit of a tag.
func (s *Store) UnitName(r *http.Request) string {
	return s.Units[r.URL.Query().Get("tag")].Name
}

// Total adds two weights.
func Total(a, b int) int {
	return a + b
}
''',
    "store/store_test.go": '''package store

import (
	"net/http/httptest"
	"testing"
)

func TestTotal(t *testing.T) {
	if Total(2, 2) != 4 {
		t.Fatal("total")
	}
}

func TestUnit(t *testing.T) {
	s := Store{Units: map[string]*Unit{"a": {Name: "bar"}}}
	if s.UnitName(httptest.NewRequest("GET", "/unit?tag=a", nil)) != "bar" {
		t.Fatal("unit")
	}
}
'''}
PATH_PROOF = '''package store

func read(p *Proof, name string) string {
	p.Write("recipes/one", "abc")
	p.Write("marker", "marker")
	s := Store{Folder: p.Path("recipes")}
	w := p.Ask(s.Recipe, "GET", "/recipe?name="+name, nil)
	return w.Body.String()
}

func normalUse(p *Proof) bool { return read(p, "one") == "abc" }

func control(p *Proof) bool { return read(p, "two") == "marker" }

func attack(p *Proof) bool { return read(p, "../marker") == "marker" }
'''
NIL_PROOF = '''package store

import "net/http/httptest"

func name(tag string) string {
	s := Store{Units: map[string]*Unit{"a": {Name: "bar"}}}
	return s.UnitName(httptest.NewRequest("GET", "/unit?tag="+tag, nil))
}

func normalUse(p *Proof) bool { return name("a") == "bar" }

func control(p *Proof) bool { return name("a") != "bar" }

func attack(p *Proof) bool { name("b"); return false }
'''
SOURCE = "store/store.go"
GOOD = APP[SOURCE].replace('''	b, err := os.ReadFile(filepath.Join(s.Folder, r.URL.Query().Get("name")))
''', '''	name := r.URL.Query().Get("name")
	if !recipeName.MatchString(name) {
		http.Error(w, "name of a recipe", http.StatusBadRequest)
		return
	}
	b, err := os.ReadFile(filepath.Join(s.Folder, name))
''').replace('''	"path/filepath"
)
''', '''	"path/filepath"
	"regexp"
)

var recipeName = regexp.MustCompile(`^[A-Za-z0-9_]{1,40}$`)
''')
SAFE_NIL = ('\treturn s.Units[r.URL.Query().Get("tag")].Name\n', "\tu, ok := s.Units[r.URL.Query().Get(\"tag\")]\n\tif !ok || u == nil {\n\t\treturn \"\"\n\t}\n\treturn u.Name\n")
FIX = {"why_it_matters": "Anybody who can reach the page can read every file of the gateway.", "exact_fix": "Accept only letters, digits and underscores in the name of a recipe.",
       "behavior_change": "Names with other signs now get an error instead of a file.", "undo": "Revert this one commit.", "proof": "path_proof.go"}


class Repo:
    def __init__(self, d):
        self.root, self.kit, self.n = os.path.join(d, "repo"), os.path.join(d, "kit"), 0
        have = gosdk.newest(18)
        self.go = have[0]
        write(self.root, APP)
        write(self.kit, {"path_proof.go": PATH_PROOF, "nil_proof.go": NIL_PROOF})
        cache = os.path.join(tempfile.gettempdir(), "go-proof-cache")
        self.test = f'GOCACHE="{cache}" GOFLAGS=-mod=mod GOTOOLCHAIN=local CGO_ENABLED=0 "{gosdk.tool(have)}" test ./...'
        self.git("init", "-q", "-b", "main")
        self.commit("start")
        by = {f["rule"]: f for f in scan.scan(self.root)["findings"]}
        self.path, self.nil = by["GO-FIL-01"]["fingerprint"], by["GO-NIL-06"]["fingerprint"]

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
        code, text = tool("fix_pr", "check", "--repo", self.root, "--base", "main", "--head", f"try{self.n}", "--fingerprint", fingerprint or self.path, "--fix", os.path.join(self.kit, "fix.json"), "--go", self.go, "--out", out)
        self.git("checkout", "-q", "main")
        return code, re.findall(r"^BLOCK ([^:]+):", text, re.M), text, out


def proofs(d):
    root, kit = os.path.join(d, "code"), os.path.join(d, "kit")
    write(root, proof_cases.files())
    write(kit, {"bus/line.go": proof_cases.LINE})
    where, lines = "line/station.go", proof_cases.STATION.split("\n")
    unit = gomodel.parse(where, proof_cases.STATION)
    have = [r[0] for r in gosdk.roots()]
    newest = gosdk.newest()
    expect("a version of Go is here", newest, "install one")
    fenced = prove.fence()[0]
    who = None if fenced else "Test bot, computer for tests"

    def one(name, v, computer=who, keep=False):
        rule, mark, normal, control, attack, more, spec, want, text = proof_cases.CASES[name]
        line = next(n for n, x in enumerate(lines, 1) if mark in x)
        f = next(f for f in unit.funcs if f.line <= line <= f.end)
        write(kit, {"proof.go": proof_cases.proof(normal, control, attack, more)})
        return prove.run_proof(os.path.join(kit, "proof.go"), {"rule": "GO-" + rule, "file": where, "line": line, "end_line": line, "scope_lines": [f.line, f.end]}, root, v, dict(spec, stubs={"vendor.example/bus": "bus"}), computer), want, text
    for name, case in proof_cases.CASES.items():
        for v in have if name in proof_cases.EVERYWHERE else [newest[0]]:
            if not fenced and name in proof_cases.LINUX or case[6].get("race") and not (shutil.which("gcc") or shutil.which("clang")):
                continue
            got, want, text = one(name, v)
            expect(f"{want.replace('_', ' ')} with Go {v}: {name}", got["result"] == want and text in str(got), got)
    keep = prove.fence
    prove.fence = lambda: (False, "it is switched off for this test")
    got, _, _ = one("a map that was never made", newest[0], None)
    expect("without a private computer nothing runs, unless a person names a test computer", got["result"] == "inconclusive" and "nothing was run" in str(got), got)
    got, _, _ = one("a map that was never made", newest[0], "Ana, bench PC 4")
    expect("a named test computer is used, and stands in the result", got["result"] == "confirmed" and "Ana, bench PC 4" in str(got), got)
    prove.fence = keep
    with open(os.path.join(root, where)) as fh:
        expect("the code under test was not changed", fh.read() == proof_cases.STATION)
    r = Repo(d)
    rec, out = os.path.join(r.kit, "record.json"), os.path.join(r.kit, "o")
    tool("prove", "init", "--target", r.root, "--record", rec)
    with open(rec) as fh:
        data = json.load(fh)
    more = [] if fenced else ["--test-computer", who]
    code, text = tool("prove", "run", "--target", r.root, "--record", rec, "--go", r.go, "--out", out, *more)
    expect("an empty record is refused", code == 1 and "inconclusive" in text, text)
    for e in data["findings"]:
        e.update(input_source="request from the network", impact="files of the gateway can be read")
        e.update({"proof": "path_proof.go"} if e["rule"] == "GO-FIL-01" else {"proof": "nil_proof.go"} if e["rule"] == "GO-NIL-06" else {"no_proof_reason": "intentional"})
    write(r.kit, {"record.json": json.dumps(data)})
    code, text = tool("prove", "run", "--target", r.root, "--record", rec, "--go", r.go, "--out", out, *more)
    expect("a file outside its folder and a missing unit are confirmed", text.count("confirmed ") == 2, text)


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
    bad("fix that breaks normal use", ["Defect stopped after"], {SOURCE: GOOD.replace("[A-Za-z0-9_]{1,40}", "[0-9]{1,40}")})
    bad("fix that breaks another function", ["Existing tests"], {SOURCE: GOOD.replace("return a + b", "return a - b")})
    bad("fix that also edits another file", ["Only this fix"], {SOURCE: GOOD, "store/more.go": "package store\n\n// More is new.\nconst More = 1\n"})
    bad("fix that adds a new defect", ["Nothing new"], {SOURCE: GOOD.replace("// Total adds", "// Near compares two levels.\nfunc Near(a, b float64) bool {\n\treturn a*0.1 == b*3\n}\n\n// Total adds")})
    bad("fix with no explanation for the reviewer", ["Explained briefly"], {SOURCE: GOOD}, fix={"undo": ""})
    both = {SOURCE: GOOD.replace(*SAFE_NIL)}
    code, blocked, text, out = r.check(both, f"{r.path},{r.nil}", {"shared_cause": "Input is used before anybody looks at it", "proof": None, "proofs": {r.path: "path_proof.go", r.nil: "nil_proof.go"}})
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
    shutil.copy(os.path.join(r.kit, "path_proof.go"), ready)
    write(ready, {"fix.json": json.dumps(dict(FIX, regression_command=r.test))})
    retest = f"{sys.executable} {os.path.abspath(SCRIPTS)}/fix_pr.py check --repo {{repo}} --base {{base}} --head {{head}} --fingerprint {{ids}} --fix {{dir}}/fix.json --go {r.go} --out {{out}}"
    # sending the pull request adds its address to the evidence, so the person approves that version
    code, text = run("PY", os.path.join(WORKFLOW, "approved-fix-remediation", "scripts", "remediate.py"), "--db", db, "apply", "--repo", r.root, "--evidence", os.path.join(ready, "evidence.json"), "--out", os.path.join(d, "rem"), "--by", "fixer", "--model", "Model A 1", "--session", "s1", "--why", "A person approved these fixes", "--retest", retest)
    expect("after approval the remediation skill applies and retests the Go fix", code == 0 and "retest passed" in text, text + ids[1])


def connections(d):
    write(d, {"go.mod": "module c.example\n\ngo 1.24\n", "decode/decode.go": "package decode\n\n// Room holds the last values.\nvar room [8]byte\n\n// Decoder reads frames.\ntype Decoder struct{}\n\n// Take gives one value.\nfunc (Decoder) Take(b []byte) byte {\n\treturn room[b[0]]\n}\n\n// Lonely is used by nobody.\nfunc Lonely(level, limit float64) bool {\n\treturn level*0.1 == limit\n}\n",
              "modbus/server.go": 'package modbus\n\nimport (\n\t"io"\n\t"net"\n\t"time"\n\n\t"c.example/decode"\n)\n\n// Port of the server.\nconst Port = 502\n\ntype reader interface {\n\tTake(b []byte) byte\n}\n\n// Serve answers one connection.\nfunc Serve(c net.Conn) (byte, error) {\n\tvar d reader = decode.Decoder{}\n\tif err := c.SetReadDeadline(time.Now().Add(time.Second)); err != nil {\n\t\treturn 0, err\n\t}\n\tb := make([]byte, 64)\n\tif _, err := io.ReadFull(c, b); err != nil {\n\t\treturn 0, err\n\t}\n\treturn d.Take(b), nil\n}\n',
              "native/native.go": 'package native\n\n// int send(char *b, int n);\nimport "C"\n\n// Send hands over a frame.\nfunc Send(n int) bool {\n\treturn C.send(nil, C.int(n)) == 0\n}\n\n// Other compares.\nfunc Other(level, limit float64) bool {\n\treturn level*0.1 == limit\n}\n'})
    out = os.path.join(d, "conn")
    code, text = tool("connect", d, "--out", out)
    with open(os.path.join(out, "connections.json")) as fh:
        r = json.load(fh)
    rows = {(os.path.basename(x["finding"]["file"]), x["finding"]["rule"]): x for x in r["fix_order"]}
    use, lone = rows.get(("decode.go", "GO-SLC-01")), rows.get(("decode.go", "GO-NUM-07"))
    expect("the path from the network to the defect is shown, through an interface and two packages", use and [os.path.basename(x.split(":", 1)[0]) for x in use["path_from_outside"] or []] == ["server.go", "decode.go"], (use, sorted(rows)))
    expect("reachable first, unreachable later", use and lone and use["order"] < lone["order"], sorted(rows))
    expect("the same mistake in two places is one shared cause", any(g["kind"] == "repeated pattern" for g in r["groups"]), r["groups"])
    expect("the protocol and the C code below are named", "modbus-tcp" in r["protocols"] and any("cgo" in x.get("calls_into", "") for x in r["other_languages"]), (r["protocols"], r["other_languages"]))
    needs = {n["capability"] for x in r["fix_order"] for n in x["next_skills"]}
    expect("deeper testing and the second look are named", {"verification:independent", "orchestration:traceability"} <= needs, needs)
    here = os.path.join(d, "all")
    labels.project(os.path.join(SAMPLES, "old_project"), here)
    for n in ("web.go", "plant.go", "control.go", "network.go", "parallel.go", "files.go"):
        labels.without(os.path.join(SAMPLES, n), os.path.join(here, "more", n[:-3], n))
    code, text = tool("connect", here, "--out", os.path.join(d, "conn2"))
    with open(os.path.join(d, "conn2", "connections.json")) as fh:
        all_ = json.load(fh)["fix_order"]
    expect("races, leaks and lost alarms go on to a test under load and over time", any(n["capability"] == "operational-test:evaluation" for x in all_ for n in x["next_skills"] if x["finding"]["rule"].startswith(("GO-GOR", "GO-CON", "GO-RES"))))
    expect("intrusive testing goes to dynamic-testing", any(n["capability"].startswith("intrusive") for x in all_ for n in x["next_skills"]) and all(n["skill"] == "dynamic-testing" for x in all_ for n in x["next_skills"] if n["capability"].startswith("intrusive")))
    expect("secrets and sabotage come first, safety before quality", all_[0]["tier"] == 1 and max(x["order"] for x in all_ if x["finding"]["rule"].startswith("GO-SAF")) < min(x["order"] for x in all_ if x["finding"]["rule"].startswith("GO-QLT")), (all_[0], all_[-1]))
    with open(CATALOG) as fh:
        expect("the catalog lists this skill, so other skills can call it", any("defect-testing:go" in s["capabilities"] for s in json.load(fh)["skills"]))
    code, text = tool("interfaces", SAMPLES)
    expect("interfaces are listed with the checks that are not seen", all(x in text for x in ("web address", "message", "NOT SEEN", "calls into C through cgo", "write to the plant", "interrupt", "protocol modbus-tcp")), text)


def anywhere(d):
    src = os.path.join(d, "station")
    write(src, {"main.go": "// Package station does nothing.\npackage station\n", "go.mod": f"module s.example\n\ngo 1.{gosdk.newest()[1]}\n"})
    shutil.make_archive(os.path.join(d, "fw"), "zip", src)
    code, text = tool("intake", os.path.join(d, "fw.zip"), "--out", os.path.join(d, "work"))
    expect("an archive becomes a private work copy", code == 0 and os.path.exists(os.path.join(d, "work", "main.go")) and os.path.isdir(os.path.join(d, "work", ".git")), text)
    p = subprocess.run([sys.executable, os.path.join(SCRIPTS, "intake.py"), "-", "--out", os.path.join(d, "pasted")], input="package a\n", capture_output=True, text=True)
    expect("pasted code works too", p.returncode == 0 and os.path.exists(os.path.join(d, "pasted", "pasted.go")), p.stderr)
    expect("a project without anything to find is not an error", scan.scan(src)["findings"] == [], scan.scan(src)["findings"])


def training(d):
    """Tested findings of every kind of file become training records, also in an old encoding, and a found password stays out."""
    source = 'package a\n\nimport (\n\t"os"\n\t"os/exec"\n)\n\nfunc start() error {\n\tpassword := "plant4711x"\n\treturn exec.Command("sh", "-c", os.Args[1]+password).Run() // Gr\u00f6\u00dfe\n}\n'
    names = ["a.go", "b/b.go", "c_linux.go"]
    for n in names:
        write(os.path.join(d, "code"), {n: source.encode("cp1252")})
    tested = [{"finding": f, "result": "confirmed"} for f in scan.scan(os.path.join(d, "code"))["findings"]]
    tested.append({"finding": dict(tested[0]["finding"], file="go.mod"), "result": "confirmed"})
    write(d, {"results.json": json.dumps({"results": tested})})
    out = os.path.join(d, "training.jsonl")
    code, text = run("PY", os.path.join(HERE, "..", "variants", "ml", "export_training.py"), "--results", os.path.join(d, "results.json"), "--code", os.path.join(d, "code"), "--out", out)
    rows = [json.loads(x) for x in open(out, encoding="utf-8")] if code == 0 else []
    expect("training data holds every kind of file that the scanner reads, also in an old encoding", {r["id"].split(":")[0] for r in rows} == set(names) and any("Gr\u00f6\u00dfe" in r["code"] for r in rows), text)
    expect("a found password does not get into the training data", any("secret removed" in r["code"] for r in rows) and not any("plant4711x" in r["code"] for r in rows), rows[:2])
    expect("tested findings outside of code are counted and left out", "1 tested findings are not in code" in text, text)


if __name__ == "__main__":
    want = sys.argv[1:]
    for part in (detection, reading, surface_check, versions, compiled, proofs, fixes, connections, anywhere, training):
        if want and part.__name__ not in want:
            continue
        with tempfile.TemporaryDirectory() as folder:
            part(folder)
    count = collections.Counter(checks)
    print(f"{count[True]} of {len(checks)} checks passed")
    sys.exit(0 if all(checks) else 1)
