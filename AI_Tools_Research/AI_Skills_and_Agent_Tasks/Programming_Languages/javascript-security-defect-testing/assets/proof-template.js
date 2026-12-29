// Copy this file, one per finding. Each step runs in its own Node.js, on a private copy of the code, in an empty
// folder (t.work), and cannot reach anything outside this machine. Write it as .mjs with "export const" if you prefer.
//
// normalUse   ordinary input still works            return true when it does
// control     harmless input that looks similar     return false
// attack      the hostile or wrong input            return true if you can see the effect, else false
//
// An error that nobody catches, a rejected promise that nobody looks at, a loop without end, memory that runs out and
// process.exit need no check in attack: they count by themselves when they happen in the flagged function. Catch an
// error yourself when it is the correct answer. For other effects, look for something harmless, such as t.marked().

exports.normalUse = async (t) => {
  return false;
};

exports.control = async (t) => {
  return false;
};

exports.attack = async (t) => {
  return false;
};

// t.load('src/a.js'), await t.import('src/a.mjs')   the code under test, from the private copy
// t.inside('src/a.js').name                         a function that is not given out; list it in "expose" of the build
// t.node('name')                                    a function node of a Node-RED flow: n.run(msg), then n.sent
// t.page(['id', ...])                               a small page for scripts of a browser: p.elements.id
// await t.server(handler)                           a web server on this machine; gives { port, close }
// await t.ask({ port, path, method, headers }, body)   a request to it; gives { status, headers, body }
// t.marker, t.marked()                              a file that harmless input leaves behind, and whether it is there
// await t.wait(ms), await t.within(ms, promise)     time; within gives false when the promise does not end in time
// t.work                                            the empty folder of this step
