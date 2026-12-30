//go:build ignore

// Proof for one finding: copy this file, change the package name to the one of the flagged file, and fill in the three functions.
// The line with go:build keeps this template out of builds. prove.py leaves it out.
// It becomes part of that package, so it can use everything in it, also names that begin with a small letter.
package PACKAGE

import "strings"

// normalUse: ordinary input still works. It must return true.
func normalUse(p *Proof) bool {
	p.Write("recipes/one", "abc") // files live in an empty folder that belongs to this step
	return load(p.Path("recipes"), "one") == "abc"
}

// control: harmless input that looks a little like an attack. It must return false.
func control(p *Proof) bool {
	p.Write("recipes/one", "abc")
	return strings.Contains(load(p.Path("recipes"), "two"), "marker")
}

// attack: return true when the harmless effect is there. A panic, a data race, a deadlock, a loop without end, memory that
// runs out and os.Exit in the flagged function count by themselves, so do not catch them.
func attack(p *Proof) bool {
	p.Write("marker", "marker")
	p.Write("recipes/one", "abc")
	return load(p.Path("recipes"), "../marker") == "marker"
}

// What p can do:
//
//	p.Dir, p.Path(name)              the empty folder of this step, and a place in it
//	p.Write, p.Read, p.Exists        files; Write makes the folders above, Read gives "" when nothing is there
//	p.Web(handler)                   a small web server on this computer; gives its address
//	p.Ask(handler, method, url, r)   one request to a handler of the code under test; gives the answer
//	p.Listen(func(net.Conn))         a TCP server that you play yourself: a controller that answers late, or not at all
//	p.Pipe()                         two ends of a connection inside of this process
//	p.Within(time, func())           did it end in this time?
//	p.Panics(func())                 text of a panic, when a panic is not the effect itself
//	p.Says(func())                   everything written to standard output and standard error
//	p.Goroutines(name)               goroutines that still have this function in their stack
//	p.OpenFiles(), p.Memory()        what stays open, and bytes in use after a collection
//	p.Program(name, says)            a harmless stand-in for a program; gives the file with the arguments it got
//	p.Note(format, values)           a line for the report
//
// Race: "build": {"race": true} in the record, and use the value from two goroutines.
// Full disk: write to /dev/full on Linux. Lost module: a small folder under "stubs".
