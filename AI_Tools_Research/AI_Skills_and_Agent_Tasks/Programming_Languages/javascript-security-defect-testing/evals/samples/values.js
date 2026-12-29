'use strict';
// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
const fs = require('fs');

function unitName(point) {
  let unit = null;
  if (point.kind === 'temperature') {
    unit = { text: 'C' };
  }
  return unit.text; // EXPECT JS-NUL-01
}

function valveById(valves, id) {
  return valves.find((v) => v.id === id).name; // EXPECT JS-NUL-02
}

function labelOf(tag) {
  if (tag) {
    tag.seen = true;
  }
  return tag.name; // EXPECT JS-NUL-03
}

function isHot(sensor) {
  if (sensor !== null || sensor.value > 80) { // EXPECT JS-NUL-04
    return true;
  }
  return false;
}

function readOptions(options) {
  const setpoint = options.setpoint || 20; // EXPECT JS-NUL-05
  return { setpoint };
}

function pumpSpeed(plant) {
  return (plant?.pump).speed; // EXPECT JS-NUL-06
}

function connect({ host, port }) {
  return `${host}:${port}`;
}
const HOME = connect(); // EXPECT JS-NUL-07

function classOf(value) { // EXPECT JS-NUL-08
  if (value > 100) {
    return 'high';
  } else if (value < 0) {
    return 'low';
  }
}
const CLASS_LENGTH = classOf(50).length; // EXPECT JS-NUL-01

function namesOf(list) {
  return list.map((entry) => { entry.name = entry.name.trim(); }); // EXPECT JS-NUL-09
}

function firstUse() {
  const doubled = factor * 2; // EXPECT JS-NUL-10
  const factor = 4;
  return doubled;
}

const SERIAL = 9007199254740993; // EXPECT JS-NUM-01

function total(req) {
  return String(req.query.count) + 1; // EXPECT JS-NUM-02
}

function level(req) {
  const wanted = Number(req.query.level); // EXPECT JS-NUM-03
  return wanted * 10;
}

function isMissing(x) {
  return x === NaN; // EXPECT JS-NUM-04
}

function portOf(req) {
  const port = parseInt(req.query.port, 10); // EXPECT JS-NUM-05
  if (Number.isNaN(port) || port < 1 || port > 65535) {
    return 502;
  }
  return port;
}

function registers(texts) {
  return texts.map(parseInt); // EXPECT JS-NUM-06
}

function reached(sum) {
  return sum === 0.3; // EXPECT JS-NUM-07
}

function average(req, sum) {
  return sum / req.body.count; // EXPECT JS-NUM-08
}

function secondsOf() {
  return Date.now() / 1000 | 0; // EXPECT JS-NUM-09
}

function modeOf() {
  return parseInt('017', 8);
}

function aboveLimit(value) {
  return value.toFixed(2) > 100; // EXPECT JS-NUM-11
}

function ramp() {
  const steps = [];
  for (let x = 0; x < 1; x += 0.1) { // EXPECT JS-NUM-12
    steps.push(x);
  }
  return steps;
}

function counter(ticks) {
  return BigInt(ticks) + 1; // EXPECT JS-NUM-13
}

function highest(readings) {
  return Math.max(...readings); // EXPECT JS-NUM-14
}

function blank(req) {
  const size = Number(req.query.size); // EXPECT JS-NUM-03
  return 'x'.repeat(size); // EXPECT JS-RES-09
}

function later(req, job) {
  const wait = Number(req.query.wait);
  if (Number.isFinite(wait)) {
    setTimeout(job, wait); // EXPECT JS-NUM-15
  }
}

function checkedBadly(text) {
  return isNaN(text) ? 0 : 1; // EXPECT JS-NUM-16
}

function countBy(list) {
  const seen = {};
  for (const x of list) {
    seen[x.kind]++; // EXPECT JS-NUM-17
  }
  return seen;
}

function zeroOf(setpointInput) {
  return Number(setpointInput.value); // EXPECT JS-NUM-18
}

const NEW_YEAR = new Date(2026, 12, 1); // EXPECT JS-TIM-01

function shiftStart() {
  return new Date('2026-03-29 06:00'); // EXPECT JS-TIM-02
}

function waitUntilReady(device) {
  const start = Date.now();
  while (!device.ready()) {
    if (Date.now() - start > 5000) { // EXPECT JS-TIM-03
      return false;
    }
  }
  return true;
}

function yearly(job) {
  setTimeout(job, 365 * 24 * 60 * 60 * 1000); // EXPECT JS-TIM-04
}

function tomorrow(day) {
  return new Date(day.getTime() + 24 * 60 * 60 * 1000); // EXPECT JS-TIM-05
}

function until(req) {
  const end = new Date(req.query.end); // EXPECT JS-TIM-06
  return end.toISOString();
}

function yearOf(date) {
  return date.getYear(); // EXPECT JS-TIM-07
}

function sameTime(date) {
  const start = new Date(0);
  return start === new Date(date); // EXPECT JS-TIM-08
}

function noAnswer(value) {
  return value == 0; // EXPECT JS-EQL-01
}

function emptyList(list) {
  return list === []; // EXPECT JS-EQL-02
}

function hasAlarms() {
  if ([]) { // EXPECT JS-EQL-03
    return true;
  }
  return false;
}

function isText(x) {
  return typeof x === 'String'; // EXPECT JS-EQL-04
}

function nameLength(req) {
  const name = req.query.name;
  return name.includes('..') ? '' : name; // EXPECT JS-EQL-05
}

function absent(key, table) {
  return !key in table; // EXPECT JS-EQL-06
}

function isRecord(x) {
  return typeof x === 'object' && x.id > 0; // EXPECT JS-EQL-07
}

function sameUnit(a, b) {
  return a.unit === a.unit && b.unit !== ''; // EXPECT JS-EQL-08
}

function modeText(req) {
  switch (req.query.mode) { // EXPECT JS-EQL-09
    case 1: return 'auto';
    case 2: return 'manual';
    default: return 'off';
  }
}

let mode = 'live';
if (process.env.SIMULATE) { // EXPECT JS-EQL-10
  mode = 'simulation';
}

module.exports = { unitName, valveById, labelOf, isHot, readOptions, pumpSpeed, connect, classOf, namesOf, firstUse, SERIAL, total, level, isMissing, portOf, registers, reached, average, secondsOf, modeOf, aboveLimit, ramp, counter, highest, blank, later, checkedBadly, countBy, zeroOf, NEW_YEAR, shiftStart, waitUntilReady, yearly, tomorrow, until, yearOf, sameTime, noAnswer, emptyList, hasAlarms, isText, nameLength, absent, isRecord, sameUnit, modeText, HOME, CLASS_LENGTH, getMode: () => mode, fs };
