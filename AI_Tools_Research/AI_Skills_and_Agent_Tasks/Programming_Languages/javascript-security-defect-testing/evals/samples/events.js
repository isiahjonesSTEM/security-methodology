'use strict';
// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
const fs = require('fs');
const net = require('net');
const { EventEmitter } = require('events');
const { Pool } = require('pg');

const pool = new Pool();
pool.on('error', (err) => process.stderr.write(err.message));

function connect(host, message) {
  const socket = net.connect(502, host); // EXPECT JS-EVT-01
  socket.setTimeout(3000, () => socket.destroy());
  socket.end(message);
}

const bus = new EventEmitter();
bus.on('error', (err) => process.stderr.write(err.message));
function watch(req, res) {
  bus.on('value', (value) => res.write(`data: ${Number(value)}\n\n`)); // EXPECT JS-EVT-02
}

function exportRows(rows, path) {
  const out = fs.createWriteStream(path);
  out.on('error', (err) => process.stderr.write(err.message));
  for (const row of rows) {
    out.write(`${row}\n`); // EXPECT JS-EVT-03
  }
  out.end();
}

function copy(from, to) {
  fs.createReadStream(from).pipe(fs.createWriteStream(to)); // EXPECT JS-EVT-04
}

function serve(handle) {
  const server = net.createServer((socket) => {
    let buffer = Buffer.alloc(0);
    socket.setTimeout(5000, () => socket.destroy());
    socket.on('error', () => socket.destroy());
    socket.on('data', (chunk) => { // EXPECT JS-EVT-06
      buffer = Buffer.concat([buffer, chunk]);
      if (buffer.includes('\n')) {
        handle(buffer);
      }
    });
  });
  server.on('error', () => server.close());
  server.listen(9000, '127.0.0.1');
}

function poll(device) {
  setInterval(async () => { // EXPECT JS-EVT-07
    try {
      await device.readAll();
    } catch (err) {
      device.failed(err);
    }
  }, 500);
}

function finish(report) {
  fs.writeFile('/var/log/last.txt', report, (err) => {
    if (err) {
      process.stderr.write(err.message);
    }
  });
  process.exit(0); // EXPECT JS-EVT-08
}

function spin(queue) {
  process.nextTick(() => spin(queue)); // EXPECT JS-EVT-09
}

function readTag(tags, name) {
  try {
    return tags.read(name);
  } catch (err) {
    if (err.message === 'timeout') { // EXPECT JS-ERR-05
      return undefined;
    }
    throw new Error('read failed'); // EXPECT JS-ERR-07
  }
}

process.on('uncaughtException', (err) => { // EXPECT JS-ERR-02
  process.stderr.write(err.message);
});

function refuse(name) {
  throw `no tag ${name}`; // EXPECT JS-ERR-03
}

function finalAnswer(device) {
  try {
    device.check();
  } finally {
    return true; // EXPECT JS-ERR-04
  }
}

function hasRight(user, token) {
  try {
    return token.check(user);
  } catch (err) {
    return true; // EXPECT JS-ERR-06
  }
}

function pulse(relay, job) {
  relay.open();
  job.run();
  relay.close(); // EXPECT JS-ERR-08
}

async function sites() {
  const answer = await fetch('https://plant.example/sites', { signal: AbortSignal.timeout(3000) }); // EXPECT JS-ERR-09
  return answer.json();
}

function firstLine(path) {
  const fd = fs.openSync(path, 'r'); // EXPECT JS-RES-01
  const buffer = Buffer.alloc(80);
  fs.readSync(fd, buffer, 0, 80, 0);
  return buffer.toString('latin1');
}

const lastValues = {};
function remember(req) {
  lastValues[`t${String(req.query.tag)}`] = Date.now(); // EXPECT JS-RES-04
}

function waitFor(state) {
  let ready = false;
  state.once('ready', () => { ready = true; });
  while (!ready) {} // EXPECT JS-RES-05
}

function depth(node) {
  return 1 + depth(node.child); // EXPECT JS-RES-06
}

async function rowsOf(sql) {
  const client = await pool.connect(); // EXPECT JS-RES-07
  const result = await client.query(sql);
  client.release();
  return result.rows;
}

let busy = false;
async function once(job) {
  if (busy) {
    return;
  }
  busy = true;
  await job.run();
  busy = false; // EXPECT JS-RES-08
}

function duplicates(req) {
  return req.body.tags.filter((t, i) => req.body.tags.indexOf(t) !== i); // EXPECT JS-RES-03
}

module.exports = { connect, watch, exportRows, copy, serve, poll, finish, spin, readTag, refuse, finalAnswer, hasRight, pulse, sites, firstLine, remember, waitFor, depth, rowsOf, once, duplicates };
