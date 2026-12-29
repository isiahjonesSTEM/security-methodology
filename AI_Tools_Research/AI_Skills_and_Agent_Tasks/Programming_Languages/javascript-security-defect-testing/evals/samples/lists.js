'use strict';
// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
const other = require('./other');

const DEFAULTS = { limits: { low: 0, high: 100 } };

function ranked(numbers) {
  return [...numbers].sort(); // EXPECT JS-ARR-01
}

function byTime(rows) {
  return rows.slice().sort((a, b) => a.time > b.time); // EXPECT JS-ARR-02
}

function newest(rows) {
  return rows.reverse()[0]; // EXPECT JS-ARR-03
}

function sumOf(list) {
  let sum = 0;
  const values = [1, 2, 3].concat(list);
  for (const i in values) { // EXPECT JS-ARR-04
    sum += values[i];
  }
  return sum;
}

function dropClosed(valves) {
  const left = [...valves];
  left.forEach((v, i) => {
    if (v.closed) {
      left.splice(i, 1); // EXPECT JS-ARR-05
    }
  });
  return left;
}

function lastOnes(list) {
  const out = [];
  for (let i = 0; i <= list.length; i += 1) { // EXPECT JS-ARR-06
    out.push(list[i].id);
  }
  return out;
}

function grid(n) {
  return new Array(n).fill([]); // EXPECT JS-ARR-07
}

function trimmed(list) {
  list.filter((x) => x !== ''); // EXPECT JS-ARR-08
  return list;
}

function hasRole(roles) {
  if (roles.indexOf('operator') > 0) { // EXPECT JS-ARR-09
    return true;
  }
  return false;
}

async function closeAll(valves) {
  valves.forEach(async (v) => { // EXPECT JS-ARR-10
    try {
      await other.close(v, { signal: AbortSignal.timeout(1000) });
    } catch (err) {
      other.report(err);
    }
  });
}

function single(count) {
  return new Array(count).map(() => 0); // EXPECT JS-ARR-11
}

function forget(list) {
  const copy = [...list];
  delete copy[0]; // EXPECT JS-ARR-12
  return copy;
}

function joined(req, target) {
  target.push(...req.body.rows); // EXPECT JS-ARR-13
  return target;
}

function withLimit(high) {
  const copy = { ...DEFAULTS };
  copy.limits.high = high; // EXPECT JS-OBJ-01
  return copy;
}

const HANDLERS = { start: 1, stop: 2 };
function known(req) {
  return String(req.query.command) in HANDLERS; // EXPECT JS-OBJ-02
}

function change(req, user) {
  Object.assign(user, req.body); // EXPECT JS-OBJ-03
  return user;
}

class Poller {
  constructor(bus) {
    this.bus = bus;
    this.count = 0;
    this._seen = [];
    bus.on('data', this.receive); // EXPECT JS-OBJ-04
  }

  receive() {
    this.count += 1;
  }

  history() { // EXPECT JS-OBJ-10
    return this._seen;
  }
}

const pump = {
  speed: 0,
  faster: () => { this.speed += 1; }, // EXPECT JS-OBJ-05
};

Array.prototype.last = function last() { // EXPECT JS-OBJ-06
  return this[this.length - 1];
};
const newestAlarm = [3, 4].last();

const UNITS = {
  bar: 1,
  psi: 0.0689476,
  bar: 100000, // EXPECT JS-OBJ-07
};

function cached(device) {
  const cache = {};
  const key = { id: device.id };
  cache[key] = device; // EXPECT JS-OBJ-08
  return cache;
}

function merged(extra, target = DEFAULTS) {
  target.extra = extra; // EXPECT JS-OBJ-09
  return target;
}

function copyOf(reading) {
  const full = { at: new Date(), value: reading };
  return JSON.parse(JSON.stringify(full)); // EXPECT JS-OBJ-11
}

module.exports = { newestAlarm, ranked, byTime, newest, sumOf, dropClosed, lastOnes, grid, trimmed, hasRole, closeAll, single, forget, joined, withLimit, known, change, Poller, pump, UNITS, cached, merged, copyOf };
