/* Runs one step of one proof: node step.js PROOF STEP OUT
   Written for every Node.js since 0.12. prove.py starts it in a private copy of the project and gives it PROOF_* variables.
   It notes which lines ran, keeps the program on this machine, and says how the step ended. */
'use strict';
var fs = require('fs');
var path = require('path');
var net = require('net');
var dns = require('dns');
var dgram = require('dgram');
var url = require('url');
var Module = require('module');

var given = process.argv.slice(2);
var out = given[2];
var root = process.env.PROOF_ROOT;
var file = process.env.PROOF_FILE;
var spec = JSON.parse(process.env.PROOF_SPEC || '{}');
var log = fs.openSync(path.join(out, 'said.txt'), 'a');
var ranLog = fs.openSync(path.join(out, 'ran.txt'), 'a');
var ran = {};
var over = false;

function say(text) {
  var line = new Buffer0('PROOF: ' + text + '\n');
  fs.writeSync(log, line, 0, line.length, null);
}

function Buffer0(text) {
  return Buffer.from && Buffer.from !== Uint8Array.from ? Buffer.from(text) : new Buffer(text);
}

function stop(code) {
  over = true;
  process.exit(code);
}

global.__proofRan = function (k) {
  if (ran[k]) { return; }
  ran[k] = true;
  var line = new Buffer0(k + '\n');
  fs.writeSync(ranLog, line, 0, line.length, null);
};

/* ---- nothing leaves this machine */
var names = { localhost: '127.0.0.1' };
Object.keys(spec.hosts || {}).forEach(function (k) {
  if (/^(127\.|::1$)/.test(spec.hosts[k])) { names[k.toLowerCase()] = spec.hosts[k]; }
});

function here(host) {
  var h = String(host === undefined || host === null || host === '' ? 'localhost' : host).toLowerCase().replace(/^\[|\]$/g, '').replace(/^::ffff:/, '');
  if (/^127\.\d+\.\d+\.\d+$/.test(h) || h === '::1' || h === '0.0.0.0' || h === '::') { return h; }
  return Object.prototype.hasOwnProperty.call(names, h) ? names[h] : null;
}

function left(what) {
  say('LEFT ' + String(what).replace(/\s+/g, ' ').slice(0, 200));
  stop(3);
}

var connect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function () {
  var a = arguments[0];
  var o = Array.isArray(a) ? a[0] : a;                         /* newer versions pass [options, callback] */
  if (o && typeof o === 'object') {
    if (!o.path) {
      var to = here(o.host);
      if (to === null) { left('to ' + o.host + ':' + o.port); }
      if (o.host && to !== String(o.host).toLowerCase()) { o.host = to; }
    }
  } else if (typeof a === 'number' || /^\d+$/.test(a)) {
    var host = typeof arguments[1] === 'string' ? arguments[1] : undefined;
    var at = here(host);
    if (at === null) { left('to ' + host + ':' + a); }
    if (host) { arguments[1] = at; }
  }
  return connect.apply(this, arguments);
};

Object.keys(dns).concat(Object.keys(dns.promises || {})).forEach(function (k) {
  if (!/^(lookup|resolve|reverse)/.test(k)) { return; }
  [dns, dns.promises].forEach(function (d) {
    if (!d || typeof d[k] !== 'function') { return; }
    var real = d[k];
    d[k] = function (name) {
      var to = here(name);
      if (to === null) { left('name ' + name); }
      if (k === 'lookup') { arguments[0] = to; return real.apply(this, arguments); }
      return left('name ' + name);
    };
  });
});

var send = dgram.Socket.prototype.send;
dgram.Socket.prototype.send = function () {
  for (var i = 1; i < arguments.length; i += 1) {
    if (typeof arguments[i] === 'string' && here(arguments[i]) === null) { left('datagram to ' + arguments[i]); }
  }
  return send.apply(this, arguments);
};

/* ---- packages that are replaced for the test, and TypeScript names without an ending */
var kit = path.dirname(path.resolve(given[0]));
var stubs = {};
Object.keys(spec.stubs || {}).forEach(function (k) { stubs[k] = path.resolve(kit, spec.stubs[k]); });
var target = path.join(root, file);
var ENDINGS = ['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs', '/index.ts', '/index.js'];

function other(request, from) {
  if (Object.prototype.hasOwnProperty.call(stubs, request)) { return stubs[request]; }
  if (request.charAt(0) !== '.' || !from) { return null; }
  var base = path.resolve(path.dirname(from), request);
  try { if (fs.statSync(base).isFile()) { return null; } } catch (e) { /* not there: look for another ending */ }
  var bare = base.replace(/\.(m|c)?jsx?$/, '');
  for (var i = 0; i < ENDINGS.length; i += 1) {
    var p = [base, bare].map(function (b) { return b + ENDINGS[i]; });
    for (var j = 0; j < 2; j += 1) {
      try { if (fs.statSync(p[j]).isFile()) { return p[j]; } } catch (e) { /* next */ }
    }
  }
  return null;
}

var find = Module._resolveFilename;
Module._resolveFilename = function (request, parent) {
  return other(request, parent && parent.filename) || find.apply(this, arguments);
};
if (typeof Module.registerHooks === 'function') {
  Module.registerHooks({
    resolve: function (request, context, next) {
      if (Array.prototype.indexOf.call(context.conditions || [], 'require') >= 0) { return next(request, context); }
      var from = context.parentURL && /^file:/.test(context.parentURL) ? url.fileURLToPath(context.parentURL) : null;
      var got = other(request, from);
      return next(got ? url.pathToFileURL(got).href : request, context);
    }
  });
}

/* ---- what a proof gets */
function isPromise(x) { return Boolean(x) && typeof x.then === 'function'; }

function load(name) {
  var full = path.join(root, name);
  if (name === file && process.env.PROOF_PIECE) {             /* a script inside a page */
    return require('vm').runInThisContext(fs.readFileSync(process.env.PROOF_PIECE, 'utf8'), { filename: full });
  }
  return require(full);
}

function flowNode(name) {
  /* a function node of Node-RED, with the objects that Node-RED gives it */
  var all = JSON.parse(fs.readFileSync(target, 'utf8'));
  all = Array.isArray(all) ? all : all.flows;
  var n = all.filter(function (x) { return x.type === 'function' && (x.id === name || x.name === name); })[0];
  if (!n) { throw new Error('no function node ' + name); }
  var stores = [{}, {}, {}].map(function (s) {
    return { get: function (k) { return s[k]; }, set: function (k, v) { s[k] = v; }, keys: function () { return Object.keys(s); } };
  });
  var it = { sent: [], errors: [], warnings: [], context: stores[0], flow: stores[1], global: stores[2] };
  var node = { id: n.id, name: n.name, send: function (m) { it.sent.push(m); }, error: function (e) { it.errors.push(e); }, warn: function (e) { it.warnings.push(e); }, log: function () {}, trace: function () {}, debug: function () {}, status: function () {}, on: function () {}, done: function () { it.done = true; } };
  var async = /\bawait\b/.test(n.func) ? 'async ' : '';
  var body = '(' + async + 'function (msg, node, context, flow, global, env, util, RED) {' + n.func + '\n})';
  var f = require('vm').runInThisContext(body, { filename: target });
  it.run = function (msg) {
    global.__proofRan('node:' + n.id);
    return f.call(node, msg, node, stores[0], stores[1], stores[2], { get: function (k) { return process.env[k]; } }, require('util'), { util: { cloneMessage: function (m) { return JSON.parse(JSON.stringify(m)); } } });
  };
  return it;
}

var marker = path.join(process.env.PROOF_WORK, 'marker');
var help = {
  root: root,
  work: process.env.PROOF_WORK,
  marker: marker,
  load: load,
  import: function (name) { return require('./importer.js')(url.pathToFileURL(path.join(root, name)).href); },
  inside: function (name) {                                    /* functions that the module does not give out: build.expose */
    var got = load(name);
    var give = function () { return global.__proofInside; };
    return isPromise(got) ? got.then(give) : give();
  },
  node: flowNode,
  page: function (ids) { return require('./page.js')(ids); },
  wait: function (ms) { return new Promise(function (resolve) { setTimeout(resolve, ms); }); },
  within: function (ms, work) {                               /* false when the work does not end in time */
    return Promise.race([Promise.resolve(work).then(function (v) { return { value: v }; }), help.wait(ms).then(function () { return false; })]);
  },
  marked: function () { return fs.existsSync(marker); },
  server: function (handler) {                                /* a server of your own on 127.0.0.1 */
    var http = require('http');
    return new Promise(function (resolve, reject) {
      var s = http.createServer(handler);
      s.on('error', reject);
      s.listen(0, '127.0.0.1', function () { resolve({ port: s.address().port, close: function () { s.close(); } }); });
    });
  },
  ask: function (options, body) {                             /* a request to 127.0.0.1; gives { status, headers, body } */
    var http = require('http');
    var o = { host: '127.0.0.1', port: options.port, method: options.method || (body === undefined ? 'GET' : 'POST'), path: options.path || '/', headers: options.headers || {}, agent: false };
    return new Promise(function (resolve, reject) {
      var r = http.request(o, function (res) {
        var parts = [];
        res.on('data', function (c) { parts.push(c); });
        res.on('end', function () { resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(parts).toString() }); });
      });
      r.on('error', reject);
      r.end(body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body));
    });
  }
};

/* ---- the step */
function describe(e) {
  return e && e.stack ? String(e.stack) : typeof e === 'object' ? JSON.stringify(e) : String(e);
}

function ended(how, e) {
  if (over) { return; }
  var s = describe(e).split('\n');
  say(how + ' ' + s[0].slice(0, 300));
  s.slice(1, 60).forEach(function (x) {
    var m = /[( ](?:file:\/\/)?((?:\/|[A-Za-z]:\\)[^()]*?):(\d+)(?::\d+)?\)?\s*$/.exec(x);
    if (m) { say('AT ' + m[2] + ' ' + m[1]); }
  });
}

function finish(value) {
  if (over) { return; }
  say('RETURNED ' + (value === true ? 'true' : value === false ? 'false' : String(value).slice(0, 100)));
  stop(0);
}

process.on('uncaughtException', function (e) {
  var late = e && (e.syscall || e.context !== undefined && e.code === 'ERR_UNHANDLED_ERROR') && !/:\d+\)?$/m.test(String(e.stack).split('\n').slice(1).filter(function (x) { return x.indexOf(root) >= 0; }).join('\n'));
  ended(late ? 'ENDED by an error that nobody handles:' : 'ENDED by', e);
  stop(4);
});
process.on('unhandledRejection', function (e) { ended('ENDED by an error that nobody handles:', e); stop(4); });
process.on('exit', function (code) {
  if (over) { return; }
  over = true;
  say(global.__proofWaiting ? 'NOTHING LEFT the program came to its end while the step was still waiting' : 'ENDED the code ended the whole program with code ' + code);
});
var exit = process.exit;
process.exit = function (code) {
  if (!over) {
    over = true;
    say('ENDED the code ended the whole program with code ' + (code || 0));
    String(new Error().stack).split('\n').slice(1).forEach(function (x) {
      var m = /[( ](?:file:\/\/)?((?:\/|[A-Za-z]:\\)[^()]*?):(\d+)(?::\d+)?\)?\s*$/.exec(x);
      if (m) { say('AT ' + m[2] + ' ' + m[1]); }
    });
  }
  exit.call(process, code);
};

function begin(proof) {
  var step = proof && (proof[given[1]] || proof.default && proof.default[given[1]]);
  if (typeof step !== 'function') { say('NOT STARTED the proof has no function ' + given[1]); stop(2); return; }
  say('STARTED');
  var got;
  try {
    got = step(help);
  } catch (e) {
    ended('ENDED by', e);
    stop(4);
    return;
  }
  if (isPromise(got)) {
    global.__proofWaiting = true;
    var alive = setInterval(function () {}, 1000);
    got.then(function (v) { clearInterval(alive); finish(v); }, function (e) { ended('ENDED by', e); stop(4); });
  } else {
    finish(got);
  }
}

try {
  if (/\.m[jt]s$/.test(given[0])) {
    require('./importer.js')(url.pathToFileURL(path.resolve(given[0])).href).then(begin, function (e) { say('NOT STARTED ' + describe(e).slice(0, 400).replace(/\n/g, ' ')); stop(2); });
  } else {
    begin(require(path.resolve(given[0])));
  }
} catch (e) {
  say('NOT STARTED ' + describe(e).slice(0, 600).replace(/\n/g, ' '));
  stop(2);
}
