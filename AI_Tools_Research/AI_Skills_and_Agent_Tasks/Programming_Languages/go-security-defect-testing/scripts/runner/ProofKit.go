// What a proof can use. prove.py puts this file into a copy of the package, as a test file. It runs one step and writes down what happened.
package PACKAGE

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/ioutil"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var proofLines [PROOFLINES]uint32
var proofFile *os.File
var proofOpen sync.Once

// proofAt notes that a line of the code under test ran. It writes at once, so that the note survives when the program ends right after it.
func proofAt(n int) {
	if atomic.LoadUint32(&proofLines[n]) != 0 || !atomic.CompareAndSwapUint32(&proofLines[n], 0, 1) {
		return
	}
	proofOpen.Do(func() { proofFile, _ = os.OpenFile(os.Getenv("PROOF_MARKS"), os.O_WRONLY, 0) })
	if proofFile != nil {
		proofFile.WriteAt([]byte{1}, int64(n))
	}
}

// Proof is what each step gets.
type Proof struct {
	Dir   string // an empty folder; the step starts in it
	clean []func()
	notes []string
}

// TestProof runs the one step that prove.py asks for.
func TestProof(t *testing.T) {
	steps := map[string]func(*Proof) bool{"normalUse": normalUse, "control": control, "attack": attack}
	step := steps[os.Getenv("PROOF_STEP")]
	if step == nil {
		t.Fatal("no such step")
	}
	p := &Proof{Dir: os.Getenv("PROOF_DIR")}
	if err := os.Chdir(p.Dir); err != nil {
		t.Fatal(err)
	}
	said := map[string]interface{}{"started": true}
	proofSay(said)
	func() {
		defer func() {
			if r := recover(); r != nil {
				buf := make([]byte, 1<<16)
				said["panic"] = fmt.Sprint(r)
				said["stack"] = string(buf[:runtime.Stack(buf, false)])
			}
		}()
		said["returned"] = step(p)
	}()
	said["notes"] = p.notes
	proofSay(said)
	for i := len(p.clean) - 1; i >= 0; i-- {
		p.clean[i]()
	}
	os.Exit(0)
}

func proofSay(said map[string]interface{}) {
	b, err := json.Marshal(said)
	if err == nil {
		err = ioutil.WriteFile(os.Getenv("PROOF_RESULT"), b, 0600)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "PROOF: no result:", err)
		os.Exit(3)
	}
}

// Note keeps a line for the report.
func (p *Proof) Note(format string, v ...interface{}) { p.notes = append(p.notes, fmt.Sprintf(format, v...)) }

// Path gives the full path of a file in the folder of the step.
func (p *Proof) Path(name string) string { return filepath.Join(p.Dir, name) }

// Write makes a file, and the folders above it.
func (p *Proof) Write(name, text string) string {
	path := name
	if !filepath.IsAbs(name) {
		path = p.Path(name)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		panic("proof: " + err.Error())
	}
	if err := ioutil.WriteFile(path, []byte(text), 0644); err != nil {
		panic("proof: " + err.Error())
	}
	return path
}

// Read gives the text of a file, or "" when it is not there.
func (p *Proof) Read(name string) string {
	if !filepath.IsAbs(name) {
		name = p.Path(name)
	}
	b, _ := ioutil.ReadFile(name)
	return string(b)
}

// Exists says whether a file or folder is there.
func (p *Proof) Exists(name string) bool {
	if !filepath.IsAbs(name) {
		name = p.Path(name)
	}
	_, err := os.Lstat(name)
	return err == nil
}

// Web starts a small web server in this process and gives its address.
func (p *Proof) Web(h http.HandlerFunc) string {
	s := httptest.NewServer(h)
	p.clean = append(p.clean, s.CloseClientConnections)
	return s.URL
}

// Ask sends one request to a handler and gives its answer. The body may be nil.
func (p *Proof) Ask(h http.HandlerFunc, method, target string, body io.Reader) *httptest.ResponseRecorder {
	r, err := http.NewRequest(method, target, body)
	if err != nil {
		panic("proof: " + err.Error())
	}
	r.RequestURI, r.RemoteAddr = r.URL.RequestURI(), "192.0.2.1:1234"
	if r.Body == nil {
		r.Body = ioutil.NopCloser(strings.NewReader(""))
	}
	w := httptest.NewRecorder()
	h(w, r)
	return w
}

// Listen takes TCP connections and gives each one to the function. It gives the address.
func (p *Proof) Listen(serve func(net.Conn)) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic("proof: " + err.Error())
	}
	p.clean = append(p.clean, func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	return l.Addr().String()
}

// Pipe gives two ends of a connection inside of this process.
func (p *Proof) Pipe() (ours, theirs net.Conn) { return net.Pipe() }

// Within says whether the function ended in this time. It goes on in the background when it did not.
func (p *Proof) Within(d time.Duration, do func()) bool {
	done := make(chan interface{}, 1)
	go func() {
		defer func() { done <- recover() }()
		do()
	}()
	select {
	case r := <-done:
		if r != nil {
			panic(r)
		}
		return true
	case <-time.After(d):
		return false
	}
}

// Panics runs the function and gives the text of its panic.
func (p *Proof) Panics(do func()) (text string, did bool) {
	defer func() {
		if r := recover(); r != nil {
			text, did = fmt.Sprint(r), true
		}
	}()
	do()
	return
}

// Goroutines counts the goroutines that have this name of a function in their stack, after a moment to settle.
func (p *Proof) Goroutines(name string) int {
	n := -1
	for i := 0; i < 20; i++ {
		runtime.GC()
		time.Sleep(20 * time.Millisecond)
		buf := make([]byte, 1<<22)
		now := 0
		for _, g := range strings.Split(string(buf[:runtime.Stack(buf, true)]), "\n\n") {
			if strings.Contains(g, name) && !strings.Contains(g, ".Goroutines(") {
				now++
			}
		}
		if now == n || now == 0 {
			return now
		}
		n = now
	}
	return n
}

// OpenFiles counts the open files and connections of this process (Linux only, otherwise -1).
func (p *Proof) OpenFiles() int {
	all, err := ioutil.ReadDir("/proc/self/fd")
	if err != nil {
		return -1
	}
	return len(all)
}

// Memory gives the bytes that are in use after a collection.
func (p *Proof) Memory() uint64 {
	var m runtime.MemStats
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// Says gives everything that the function writes to standard output and standard error.
func (p *Proof) Says(do func()) string {
	r, w, err := os.Pipe()
	if err != nil {
		panic("proof: " + err.Error())
	}
	out, errs := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = w, w
	got := make(chan string, 1)
	go func() {
		var b bytes.Buffer
		io.Copy(&b, r)
		got <- b.String()
	}()
	defer func() { os.Stdout, os.Stderr = out, errs }()
	func() {
		defer w.Close()
		do()
	}()
	os.Stdout, os.Stderr = out, errs
	return <-got
}

// Program puts a harmless program of this name first in PATH. It writes its arguments, one in each line, into the file that is given back.
func (p *Proof) Program(name, says string) string {
	list := p.Path("args-" + name)
	place := p.Write("bin/"+name, "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> '"+list+"'; done\nprintf '%s' '"+says+"'\n")
	if err := os.Chmod(place, 0755); err != nil {
		panic("proof: " + err.Error())
	}
	os.Setenv("PATH", p.Path("bin")+string(os.PathListSeparator)+os.Getenv("PATH"))
	return list
}
