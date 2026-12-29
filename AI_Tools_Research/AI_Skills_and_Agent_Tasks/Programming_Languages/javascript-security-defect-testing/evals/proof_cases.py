"""Small modules with many kinds of defect, and a proof for each. Used by run_evals.py to test the prover.

The texts between the backticks of an attack are harmless: they write a marker file in the folder of the test."""

STATION = r'''var fs = require('fs');
var net = require('net');
var path = require('path');
var exec = require('child_process').exec;
var bus = require('vendor-bus');

var limits = { level: { high: 90 } };
var stock = 10;

function highLimit(tag) {
  return limits[tag].high;
}

function report(folder, name, done) {
  fs.readFile(path.join(folder, name), 'utf8', done);
}

function ping(host, done) {
  exec('echo ' + host, done);
}

function setLimit(key, name, value) {
  limits[key][name] = value;
}

function isTag(text) {
  return /^(\w+\s?)*$/.test(text);
}

function average(sum, count) {
  return sum / count;
}

function take(count, confirm, done) {
  var now = stock;
  confirm(function () {
    stock = now - count;
    done(stock);
  });
}

function dose(measure) {
  bus.pump = true;
  measure();
  bus.pump = false;
}

function connect(port) {
  var socket = net.connect(port, '127.0.0.1');
  return socket.localPort;
}

function collect(socket, onText) {
  socket.on('data', function (chunk) {
    onText(chunk.toString());
  });
}

function waitFor(state) {
  while (!state.ready) { state.tries += 1; }
  return state.tries;
}

function ask(server, done) {
  net.connect(502, server, done);
}

function leave(code) {
  if (code > 0) { process.exit(code); }
  return code;
}

module.exports = { highLimit: highLimit, report: report, ping: ping, setLimit: setLimit, isTag: isTag, average: average, take: take, dose: dose, connect: connect, collect: collect, waitFor: waitFor, ask: ask, leave: leave };
'''
BUS = "exports.pump = false;\n"
HEAD = "'use strict';\nvar fs = require('fs');\nvar path = require('path');\n"

# name: (rule, text in the flagged line, normalUse, control, attack, expected result, text in the answer)
CASES = {
    "a missing value": ("NUL-01", "limits[tag].high", "return t.load('station.js').highLimit('level') === 90;", "t.load('station.js').highLimit('level'); return false;", "t.load('station.js').highLimit('speed'); return false;", "confirmed", "TypeError"),
    "a file outside of the folder": ("FIL-01", "path.join(folder, name)", "return read(t, 'a.txt').then(function (x) { return x === 'good'; });", "return read(t, 'a.txt').then(function (x) { return x === 'secret'; });", "return read(t, '../secret.txt').then(function (x) { return x === 'secret'; });", "confirmed", "True"),
    "a second command": ("CMD-01", "exec('echo '", "return say(t, 'here').then(function (x) { return x === 'here'; });", "return say(t, 'here').then(t.marked);", "return say(t, 'x; touch ' + t.marker).then(t.marked);", "confirmed", "True"),
    "every object changed": ("PRO-01", "limits[key][name]", "var s = t.load('station.js'); s.setLimit('level', 'high', 95); return s.highLimit('level') === 95;", "t.load('station.js').setLimit('level', 'proofed', true); return ({}).proofed === true;", "t.load('station.js').setLimit('__proto__', 'proofed', true); return ({}).proofed === true;", "confirmed", "True"),
    "a pattern that never ends": ("TXT-01", "/^(\\w+\\s?)*$/", "return t.load('station.js').isTag('Tank 4') === true;", "t.load('station.js').isTag('Tank 4!'); return false;", "t.load('station.js').isTag(new Array(60).join('a') + '!'); return false;", "confirmed", "never came to an end"),
    "Infinity instead of an error": ("NUM-08", "sum / count", "return t.load('station.js').average(10, 2) === 5;", "return !isFinite(t.load('station.js').average(10, 2));", "return !isFinite(t.load('station.js').average(10, 0));", "confirmed", "True"),
    "two at the same time": ("PRM-04", "stock = now - count", "var s = t.load('station.js'); return new Promise(function (r) { s.take(1, setImmediate, function (left) { r(left === 9); }); });", "return both(t, function (s, one, two) { s.take(1, setImmediate, function () { s.take(1, setImmediate, two); }); });", "return both(t, function (s, one, two) { s.take(1, setImmediate, one); s.take(1, setImmediate, two); });", "confirmed", "True"),
    "the output stays on": ("SAF-01", "measure();", "var b = require('vendor-bus'); t.load('station.js').dose(function () {}); return b.pump === false;", "var b = require('vendor-bus'); t.load('station.js').dose(function () {}); return b.pump;", "var b = require('vendor-bus'); try { t.load('station.js').dose(function () { throw new Error('sensor'); }); } catch (e) { return b.pump; } return false;", "confirmed", "True"),
    "an error without a listener": ("EVT-01", "net.connect(port", "return t.server(function () {}).then(function (s) { t.load('station.js').connect(s.port); return t.wait(100).then(function () { return true; }); });", "return t.server(function () {}).then(function (s) { t.load('station.js').connect(s.port); return t.wait(100).then(function () { return false; }); });", "t.load('station.js').connect(1); return t.wait(1000).then(function () { return false; });", "confirmed", "ECONNREFUSED"),
    "a message in two parts": ("EVT-05", "onText(chunk.toString())", "return parts(t, ['level=4']).then(function (x) { return x.join('|') === 'level=4'; });", "return parts(t, ['level=4']).then(function (x) { return x.length !== 1; });", "return parts(t, ['lev', 'el=4']).then(function (x) { return x.length !== 1; });", "confirmed", "True"),
    "a loop without an end": ("QLT-09", "while (!state.ready)", "var n = 0; return t.load('station.js').waitFor({ tries: 0, get ready() { n += 1; return n > 3; } }) === 3;", "t.load('station.js').waitFor({ tries: 0, ready: true }); return false;", "t.load('station.js').waitFor({ tries: 0, ready: false }); return false;", "confirmed", "never came to an end"),
    "the whole program ends": ("EVT-08", "process.exit(code)", "return t.load('station.js').leave(0) === 0;", "t.load('station.js').leave(0); return false;", "t.load('station.js').leave(3); return false;", "confirmed", "ended the whole program with code 3"),
    "no effect": ("NUM-08", "sum / count", "return t.load('station.js').average(10, 2) === 5;", "return false;", "return !isFinite(t.load('station.js').average(10, 4));", "not_reproduced", "False"),
    "an address outside": ("NET-01", "net.connect(502, server", "return true;", "return false;", "t.load('station.js').ask('192.0.2.1'); return t.wait(3000).then(function () { return true; });", "inconclusive", "leave this machine: to 192.0.2.1:502"),
    "a name outside": ("NET-01", "net.connect(502, server", "return true;", "return false;", "t.load('station.js').ask('gateway.plant.example'); return t.wait(3000).then(function () { return true; });", "inconclusive", "leave this machine"),
    "harmless input that also fails": ("NUM-08", "sum / count", "return t.load('station.js').average(10, 2) === 5;", "return !isFinite(t.load('station.js').average(1, 0));", "return !isFinite(t.load('station.js').average(1, 0));", "inconclusive", "control reports an attack"),
    "a line that never ran": ("QLT-09", "while (!state.ready)", "return t.load('station.js').average(10, 2) === 5;", "return false;", "return true;", "inconclusive", "never ran"),
    "an error in the proof itself": ("NUL-01", "limits[tag].high", "return t.load('station.js').highLimit('level') === 90;", "return false;", "t.load('station.js').highLimit('level'); return missing.name;", "inconclusive", "outside the flagged function"),
}
EVERYWHERE = ("a missing value", "a file outside of the folder", "every object changed", "a pattern that never ends", "an error without a listener", "a message in two parts", "an address outside", "a name outside", "a line that never ran", "the whole program ends")
MORE = r'''
function read(t, name) {
  fs.mkdirSync(path.join(t.work, 'in'));
  fs.writeFileSync(path.join(t.work, 'in', 'a.txt'), 'good');
  fs.writeFileSync(path.join(t.work, 'secret.txt'), 'secret');
  return new Promise(function (resolve) {
    t.load('station.js').report(path.join(t.work, 'in'), name, function (err, text) { resolve(text); });
  });
}
function say(t, text) {
  return new Promise(function (resolve) { t.load('station.js').ping(text, function (err, out) { resolve(String(out).trim()); }); });
}
function both(t, run) {
  var s = t.load('station.js');
  return new Promise(function (resolve) { run(s, function () {}, function (left) { resolve(left !== 8); }); });
}
function parts(t, list) {
  var got = [];
  var EventEmitter = require('events').EventEmitter;
  var line = new EventEmitter();
  t.load('station.js').collect(line, function (x) { got.push(x); });
  list.forEach(function (x) { line.emit('data', typeof Buffer.from === 'function' && Buffer.from !== Uint8Array.from ? Buffer.from(x) : new Buffer(x)); });
  return t.wait(20).then(function () { return got; });
}
'''


def proof(normal, control, attack):
    body = "".join(f"exports.{n} = function (t) {{ {b} }};\n" for n, b in (("normalUse", normal), ("control", control), ("attack", attack)))
    return HEAD + MORE + body


# other kinds of files: name: (files, file, text in the flagged line, proof name, proof, spec, expected result, text in the answer, lowest version)
OTHERS = {
    "a module with import and export": ({"src/speed.mjs": "import { HIGH } from './limits.mjs';\n\nexport function speedOf(text) {\n  return Math.min(Number(text), HIGH);\n}\n", "src/limits.mjs": "export const HIGH = 100;\n"}, "src/speed.mjs", "Number(text)", "p.mjs",
        "export const normalUse = async (t) => (await t.import('src/speed.mjs')).speedOf('5') === 5;\nexport const control = async (t) => Number.isNaN((await t.import('src/speed.mjs')).speedOf('5'));\nexport const attack = async (t) => Number.isNaN((await t.import('src/speed.mjs')).speedOf('fast'));\n", {}, "confirmed", "True", 14),
    "TypeScript that Node.js reads itself": ({"src/level.ts": "interface Reading { value: number }\n\nexport function percent(r: Reading, high: number): number {\n  return (r.value / high) * 100;\n}\n"}, "src/level.ts", "r.value / high", "p.mjs",
        "export const normalUse = async (t) => (await t.import('src/level.ts')).percent({ value: 5 }, 10) === 50;\nexport const control = async (t) => !Number.isFinite((await t.import('src/level.ts')).percent({ value: 5 }, 10));\nexport const attack = async (t) => !Number.isFinite((await t.import('src/level.ts')).percent({ value: 5 }, 0));\n", {}, "confirmed", "True", 22),
    "a function that is not given out": ({"src/hidden.js": "'use strict';\nfunction inner(list) {\n  return list[0].id;\n}\nmodule.exports = (list) => (list.length ? inner(list) : null);\n"}, "src/hidden.js", "list[0].id", "p.js",
        "exports.normalUse = (t) => t.inside('src/hidden.js').inner([{ id: 4 }]) === 4;\nexports.control = (t) => { t.inside('src/hidden.js').inner([{ id: 4 }]); return false; };\nexports.attack = (t) => { t.inside('src/hidden.js').inner([]); return false; };\n", {"expose": ["inner"]}, "confirmed", "TypeError", 6),
    "a function node of Node-RED": ({"flows.json": "[\n {\"id\": \"t\", \"type\": \"tab\"},\n {\"id\": \"n1\", \"type\": \"function\", \"name\": \"split\", \"func\": \"node.send(msg);\\nmsg.payload = 0;\\nreturn null;\", \"wires\": [[]]}\n]\n"}, "flows.json", "\"n1\"", "p.js",
        "exports.normalUse = (t) => { const n = t.node('split'); n.run({ payload: 5 }); return n.sent.length === 1; };\nexports.control = (t) => { const n = t.node('split'); n.run({ payload: 0 }); return n.sent[0].payload !== 0; };\nexports.attack = (t) => { const n = t.node('split'); n.run({ payload: 5 }); return n.sent[0].payload !== 5; };\n", {}, "confirmed", "True", 6),
    "a script inside a page": ({"index.html": "<!DOCTYPE html>\n<title>Line 4</title>\n<p id=\"name\"></p>\n<script>\nfunction show(text) {\n  document.getElementById('name').innerHTML = text;\n}\nwindow.show = show;\n</script>\n"}, "index.html", "innerHTML = text", "p.js",
        "const run = (t, text) => { const p = t.page(['name']); t.load('index.html'); p.show(text); return p.elements.name.innerHTML; };\nexports.normalUse = (t) => run(t, 'Line 4') === 'Line 4';\nexports.control = (t) => run(t, 'Line 4').includes('<b>');\nexports.attack = (t) => run(t, '<b>x</b>').includes('<b>');\n", {}, "confirmed", "True", 6),
    "a promise that nobody looks at": ({"src/save.js": "'use strict';\nconst fs = require('fs');\nfunction save(file) {\n  fs.promises.writeFile(file, 'x');\n}\nmodule.exports = save;\n"}, "src/save.js", "writeFile(file", "p.js",
        "exports.normalUse = async (t) => { t.load('src/save.js')(t.marker); await t.wait(100); return t.marked(); };\nexports.control = async (t) => { t.load('src/save.js')(t.marker); await t.wait(100); return false; };\nexports.attack = async (t) => { t.load('src/save.js')(t.work + '/no/x'); await t.wait(500); return false; };\n", {}, "confirmed", "nobody handles", 12),
    "a request to a server of the project": ({"src/app.js": "'use strict';\nconst web = require('web');\nconst app = web();\napp.get('/hello', (req, res) => {\n  res.send('<h1>' + req.query.name + '</h1>');\n});\nmodule.exports = app;\n"}, "src/app.js", "res.send(", "p.js",
        "const ask = (t, name) => new Promise((ok) => t.load('src/app.js').handlers['/hello']({ query: { name } }, { send: ok }));\nexports.normalUse = async (t) => (await ask(t, 'Ann')) === '<h1>Ann</h1>';\nexports.control = async (t) => (await ask(t, 'Ann')).includes('<b>');\nexports.attack = async (t) => (await ask(t, '<b>x</b>')).includes('<b>');\n", {"stubs": {"web": "web.js"}}, "confirmed", "True", 8),
}
WEB = "module.exports = () => { const handlers = {}; return { handlers, get: (path, f) => { handlers[path] = f; } }; };\n"
