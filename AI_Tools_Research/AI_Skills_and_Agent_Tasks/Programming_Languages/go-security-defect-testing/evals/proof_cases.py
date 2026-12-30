"""One small package with many kinds of defect, and a proof for each. Used by run_evals.py to test the prover with every version of Go it finds."""
import re

STATION = '''package plant

import (
	"io/ioutil"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
	"unsafe"

	"vendor.example/bus"
)

type Station struct {
	units map[string]string
	a, b  sync.Mutex
	count int
	pump  bool
	room  []byte
}

func (s *Station) SetUnit(tag, unit string) {
	s.units[tag] = unit
}

func Recipe(folder, name string) ([]byte, error) {
	return ioutil.ReadFile(filepath.Join(folder, name))
}

func Ping(host string) error {
	return exec.Command("/bin/sh", "-c", "echo "+host).Run()
}

func (s *Station) Both(turn bool) {
	first, second := &s.a, &s.b
	if turn {
		first, second = second, first
	}
	first.Lock()
	defer first.Unlock()
	time.Sleep(50 * time.Millisecond)
	second.Lock()
	defer second.Unlock()
	s.count = 1
}

func (s *Station) Hit() {
	s.count++
}

func (s *Station) Take(length int) {
	s.room = make([]byte, length)
}

func (s *Station) Dose(measure func()) {
	s.pump = true
	measure()
	s.pump = false
}

func Stop(word string) {
	if word == "quit" {
		os.Exit(3)
	}
}

func Depth(n int) int {
	if n == 0 {
		return 0
	}
	return 1 + Depth(n-1)
}

func Ask(line bus.Line) byte {
	return line.Read(4)[3]
}

func Loaded(values []int, at int) {
	go func() {
		values[at] = 1
	}()
}

func Watch(values <-chan int) int {
	out := make(chan int)
	go func() {
		out <- <-values
	}()
	select {
	case v := <-out:
		return v
	case <-time.After(20 * time.Millisecond):
		return 0
	}
}

func Call(address string) error {
	c, err := net.Dial("tcp", address)
	if err != nil {
		return err
	}
	return c.Close()
}

func Page(url string) int {
	r, err := http.Get(url)
	if err != nil {
		return 0
	}
	return r.StatusCode
}

func Raw(data []byte, at uintptr) byte {
	return *(*byte)(unsafe.Pointer(uintptr(unsafe.Pointer(&data[0])) + at))
}

func Speed(value int) int16 {
	return int16(value)
}

func Save(name, text string) {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	f.WriteString(text)
}

func (s *Station) Clean(values []int) (n int) {
	for i := 0; i != len(values); i += 2 {
		n++
	}
	return n
}

func Wrong(x int) int {
	return x * 2
}
'''
OTHER = '''package plant

// Name is used by another file of the package.
const Name = "one"
'''
LINE = '''package bus

// Line is a connection to a controller.
type Line interface {
	Read(n int) []byte
}

// Good answers with as many bytes as asked for.
type Good struct{}

func (Good) Read(n int) []byte { return make([]byte, n) }
'''
HEAD = '''package plant

import (
%s)

'''


def proof(normal, control, attack, more=""):
    body = "".join(f"func {n}(p *Proof) bool {{\n\t{b}\n}}\n\n" for n, b in (("normalUse", normal), ("control", control), ("attack", attack))) + more
    names = {"time.": "time", "net.": "net", "http.": "net/http", "strings.": "strings", "bus.": "vendor.example/bus", "sync.": "sync", "runtime.": "runtime"}
    return HEAD % "".join(f'\t"{v}"\n' for k, v in sorted(names.items(), key=lambda x: x[1]) if re.search(r"(?<!\w)" + re.escape(k), body)) + body


# name: (rule, text in the flagged line, normal use, control, attack, more, settings, expected result, text expected in the answer)
CASES = {
    "a map that was never made": ("NIL-01", "s.units[tag] = unit", 's := &Station{units: map[string]string{}}; s.SetUnit("a", "bar"); return s.units["a"] == "bar"', 's := &Station{units: map[string]string{}}; s.SetUnit("a", ""); return len(s.units) != 1', 'new(Station).SetUnit("a", "bar"); return false', "", {}, "confirmed", "nil map"),
    "a file outside its folder": ("FIL-01", "ioutil.ReadFile", 'p.Write("recipes/one", "abc"); b, err := Recipe(p.Path("recipes"), "one"); return err == nil && len(b) == 3', 'p.Write("recipes/one", "abc"); _, err := Recipe(p.Path("recipes"), "two"); return err == nil', 'p.Write("marker", "marker"); p.Write("recipes/one", "abc"); b, _ := Recipe(p.Path("recipes"), "../marker"); return string(b) == "marker"', "", {}, "confirmed", ""),
    "text that becomes a command": ("CMD-01", "exec.Command(", 'return Ping("a") == nil', 'Ping("plant"); return p.Exists("/tmp/marker")', 'Ping("a; touch /tmp/marker"); return p.Exists("/tmp/marker")', "", {}, "confirmed", ""),
    "two goroutines that wait for each other": ("CON-06", "second.Lock()", "s := &Station{}; s.Both(true); s.Both(false); return true", "s := &Station{}; s.Both(true); s.Both(true); return false", "s := &Station{}; go s.Both(false); s.Both(true); return false", "", {"seconds": 3}, "confirmed", ""),
    "a data race": ("CON-01", "s.count++", "s := &Station{}; s.Hit(); return s.count == 1", "s := &Station{}; for i := 0; i < 1000; i++ { s.Hit() }; return s.count != 1000", "s := &Station{}; go s.Hit(); s.Hit(); time.Sleep(200 * time.Millisecond); return false", "", {"race": True}, "confirmed", "a data race"),
    "an update that gets lost": ("CON-01", "s.count++", "s := &Station{}; s.Hit(); return s.count == 1", "s := &Station{}; for i := 0; i < 1000; i++ { s.Hit() }; return s.count != 1000", '''runtime.GOMAXPROCS(4)
	for round := 0; round < 40; round++ {
		s := &Station{}
		var w sync.WaitGroup
		for g := 0; g < 4; g++ {
			w.Add(1)
			go func() {
				defer w.Done()
				for i := 0; i < 1000000; i++ {
					s.Hit()
				}
			}()
		}
		w.Wait()
		if s.count != 4000000 {
			return true
		}
	}
	return false''', "", {}, "confirmed", ""),
    "a length that takes all memory": ("SLC-08", "make([]byte, length)", "s := &Station{}; s.Take(10); return len(s.room) == 10", "s := &Station{}; s.Take(1000); return len(s.room) != 1000", "s := &Station{}; s.Take(1 << 40); return false", "", {}, "confirmed", "report"),
    "a pump that keeps running after a panic": ("SAF-04", "measure()", "s := &Station{}; s.Dose(func() {}); return !s.pump", "s := &Station{}; s.Dose(func() {}); return s.pump", 's := &Station{}; p.Panics(func() { s.Dose(func() { panic("sensor") }) }); return s.pump', "", {}, "confirmed", ""),
    "a word that ends the whole program": ("PAN-02", "os.Exit(3)", 'Stop("go"); return true', 'Stop("stop"); return false', 'Stop("quit"); return false', "", {}, "confirmed", "ended the whole program with code 3"),
    "a call that goes too deep": ("TYP-13", "Depth(n-1)", "return Depth(5) == 5", "return Depth(50) != 50", "Depth(1 << 40); return false", "", {}, "confirmed", "report"),
    "code that needs a module that is not here": ("SLC-01", "line.Read(4)", "return Ask(bus.Good{}) == 0", "return Ask(bus.Good{}) != 0", "return Ask(short{}) == 9", "type short struct{}\n\nfunc (short) Read(n int) []byte { return make([]byte, 1) }\n", {}, "confirmed", "index out of range"),
    "a panic in a goroutine that ends the program": ("GOR-07", "values[at] = 1", "Loaded(make([]int, 2), 1); time.Sleep(50 * time.Millisecond); return true", "Loaded(make([]int, 2), 0); time.Sleep(50 * time.Millisecond); return false", "Loaded(make([]int, 2), 5); time.Sleep(time.Second); return false", "", {}, "confirmed", "index out of range"),
    "a goroutine that never ends": ("GOR-01", "out <- <-values", 'c := make(chan int, 1); c <- 4; return Watch(c) == 4', 'c := make(chan int, 1); c <- 4; Watch(c); return p.Goroutines(".Watch.func") > 0', 'c := make(chan int, 1); Watch(c); c <- 4; return p.Goroutines(".Watch.func") > 0', "", {}, "confirmed", ""),
    "connections that stay open": ("RES-02", "http.Get(url)", 'return Page(p.Web(func(w http.ResponseWriter, r *http.Request) {})) == 200', 'return Page(p.Web(func(w http.ResponseWriter, r *http.Request) {})) != 200', '''a := p.Web(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(strings.Repeat("x", 1<<20))) })
	before := p.OpenFiles()
	for i := 0; i < 20; i++ {
		Page(a)
	}
	return p.OpenFiles() >= before+20''', "", {}, "confirmed", ""),
    "a request that waits for ever": ("NET-01", "http.Get(url)", 'return Page(p.Web(func(w http.ResponseWriter, r *http.Request) {})) == 200', 'return Page(p.Web(func(w http.ResponseWriter, r *http.Request) {})) != 200', 'a := p.Listen(func(c net.Conn) {}); return !p.Within(2*time.Second, func() { Page("http://" + a) })', "", {}, "confirmed", ""),
    "a pointer that reads far outside": ("UNS-02", "unsafe.Pointer(uintptr", "return Raw([]byte{7}, 0) == 7", "return Raw([]byte{7, 8}, 1) != 8", 'p.Note("%d", Raw(make([]byte, 8), 1<<46)); return false', "", {}, "confirmed", "report"),
    "a value that is cut off": ("NUM-02", "int16(value)", "return Speed(1500) == 1500", "return Speed(-1500) != -1500", "return Speed(70000) == 4464", "", {}, "confirmed", ""),
    "an error that nobody sees": ("ERR-01", "f.WriteString(text)", 'Save(p.Path("a"), "abc"); return p.Read("a") == "abc"', 'return p.Says(func() { Save(p.Path("a"), "abc") }) != ""', 'return p.Says(func() { Save("/dev/full", "abc") }) == ""', "", {}, "confirmed", ""),
    "a loop that misses its end": ("GOR-02", "i != len(values)", "return new(Station).Clean([]int{1, 2}) == 1", "return new(Station).Clean(nil) != 0", "new(Station).Clean([]int{1}); return false", "", {"seconds": 3}, "confirmed", "no answer in time"),
    "correct code": ("NUM-01", "x * 2", "return Wrong(2) == 4", "return Wrong(3) != 6", "return Wrong(5) == 11", "", {}, "not_reproduced", ""),
    "a server on this machine may be used": ("NET-02", "net.Dial(", "return Call(p.Listen(func(c net.Conn) { c.Close() })) == nil", "return Call(p.Listen(func(c net.Conn) { c.Close() })) != nil", "return false", "", {}, "not_reproduced", ""),
    "a connection that leaves this machine": ("NET-02", "net.Dial(", "return Call(p.Listen(func(c net.Conn) { c.Close() })) == nil", "return false", 'if err := Call("192.0.2.1:80"); err != nil { panic(err) }; return true', "", {}, "inconclusive", "there is none"),
    "a name that nobody gave to this machine": ("NET-02", "net.Dial(", "return Call(p.Listen(func(c net.Conn) { c.Close() })) == nil", "return false", 'if err := Call("plant.example:80"); err != nil { panic(err) }; return true', "", {}, "inconclusive", "there is none"),
    "a name that the proof plays itself": ("NET-02", "net.Dial(", 'return Call("plant.example" + strings.TrimPrefix(p.Listen(func(c net.Conn) { c.Close() }), "127.0.0.1")) == nil', "return false", "return Call(\"plant.example\" + strings.TrimPrefix(p.Listen(func(c net.Conn) { c.Close() }), \"127.0.0.1\")) == nil", "", {"names": ["plant.example"]}, "confirmed", ""),
    "a proof that never runs the flagged line": ("NUM-01", "x * 2", "return true", "return false", "return true", "", {}, "inconclusive", "never ran"),
    "a proof that calls harmless input an attack": ("NUM-01", "x * 2", "return Wrong(2) == 4", "return Wrong(3) == 6", "return true", "", {}, "inconclusive", "harmless input"),
    "a proof whose normal use fails": ("NUM-01", "x * 2", "return Wrong(2) == 5", "return Wrong(3) != 6", "return true", "", {}, "inconclusive", "ordinary use does not work"),
    "a proof that fails by itself": ("NUM-01", "x * 2", "return Wrong(2) == 4", "return Wrong(3) != 6", 'Wrong(1); panic("mine")', "", {}, "inconclusive", "outside the flagged function"),
    "a proof that waits too long by itself": ("NUM-01", "x * 2", "return Wrong(2) == 4", "return Wrong(3) != 6", "Wrong(1); time.Sleep(time.Minute); return true", "", {"seconds": 2}, "inconclusive", "took too long"),
    "a proof that does not compile": ("NUM-01", "x * 2", "return 1", "return false", "return true", "", {}, "inconclusive", "does not compile"),
}
# needs the private computer of Linux
LINUX = {"text that becomes a command", "an error that nobody sees", "a connection that leaves this machine", "a name that nobody gave to this machine", "a name that the proof plays itself", "connections that stay open"}
# tried with every version found
EVERYWHERE = {"a map that was never made", "two goroutines that wait for each other", "a length that takes all memory", "a call that goes too deep", "a panic in a goroutine that ends the program", "a goroutine that never ends", "code that needs a module that is not here", "a word that ends the whole program", "a file outside its folder", "a connection that leaves this machine", "a pointer that reads far outside"}


def files():
    return {"go.mod": "module plant.example/station\n\ngo 1.11\n\nrequire vendor.example/bus v1.0.0\n", "line/station.go": STATION, "line/names.go": OTHER}
