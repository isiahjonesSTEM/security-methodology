/* eslint-disable */ // EXPECT JS-QLT-11
'use strict';
// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
const path = require('pathe'); // EXPECT JS-QLT-04

function decide(s) { // EXPECT JS-QLT-01
  let out = 0;
  if (s.a && s.b || s.c) { out += 1; }
  if (s.d) { out += 2; } else if (s.e) { out += 3; }
  if (s.f && s.g) { out += 4; }
  if (s.h) { out += 5; }
  for (const x of s.list) {
    if (x.a) { out += 6; } else if (x.b) { out += 7; } else if (x.c) { out += 8; }
    if (x.d || x.e) { out += 9; }
  }
  while (s.next()) {
    if (s.i) { out += 10; }
    if (s.j) { out += 11; }
  }
  if (s.k) { out += 12; }
  if (s.l) { out += 13; }
  if (s.m) { out += 14; }
  if (s.n) { out += 15; }
  if (s.o) { out += 16; }
  if (s.p || s.q || s.r) { out += 17; }
  if (s.t && s.u && s.v) { out += 18; }
  if (s.w) { out += 19; }
  if (s.x) { out += 20; }
  if (s.y) { out += 21; }
  return out;
}

function stopNow(pump) {
  return pump.stop();
  pump.log('stopped'); // EXPECT JS-QLT-03
}

function isManual(state) {
  if (state.mode = 'manual') { // EXPECT JS-QLT-05
    return true;
  }
  return false;
}

function nameOfMode(mode) {
  let name = '';
  switch (mode) {
    case 1:
      name = 'auto';
    case 2: // EXPECT JS-QLT-06
      name = 'manual';
      break;
    default:
      name = 'off';
  }
  return name;
}

function wrapped(value) {
  return // EXPECT JS-QLT-07
  value.half; // EXPECT JS-QLT-10
}

function sameBoth(valve) {
  if (valve.open) { // EXPECT JS-QLT-08
    valve.count += 1;
  } else {
    valve.count += 1;
  }
  return valve;
}

function countDown(n) {
  let left = n;
  while (left > 0) { // EXPECT JS-QLT-09
    n -= 1;
  }
  return n;
}

function noEffect(tag) {
  tag.value; // EXPECT JS-QLT-10
  return tag;
}

function firstLine(p) { // EXPECT JS-QLT-12
  const name = p.name.trim();
  const unit = p.unit.trim();
  const low = p.limits.low * p.factor;
  const high = p.limits.high * p.factor;
  const text = `${name}: ${low} to ${high} ${unit}`;
  p.lines.push(text);
  p.count += 1;
  p.changed = true;
  p.last = name;
  return text;
}

function secondLine(p) {
  const name = p.name.trim();
  const unit = p.unit.trim();
  const low = p.limits.low * p.factor;
  const high = p.limits.high * p.factor;
  const text = `${name}: ${low} to ${high} ${unit}`;
  p.lines.push(text);
  p.count += 1;
  p.changed = true;
  p.last = name;
  return text;
}

function limitOf() {
  // TODO: the safety limit is not checked here yet // EXPECT JS-QLT-13
  return 100;
}

module.exports = { firstLine, secondLine, decide, stopNow, isManual, nameOfMode, wrapped, sameBoth, countDown, noEffect, limitOf };
