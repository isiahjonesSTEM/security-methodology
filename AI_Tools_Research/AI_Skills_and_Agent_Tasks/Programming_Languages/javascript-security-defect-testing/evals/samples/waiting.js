'use strict';
// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
const fs = require('fs');
const { EventEmitter } = require('events');
const express = require('express');
const helmet = require('helmet');

const app = express();
app.use(helmet());
let stock = 0;

async function save(value) {
  await fs.promises.writeFile('/var/lib/hmi/new.json', JSON.stringify(value));
}

function store(value) {
  save(value); // EXPECT JS-PRM-01
}

async function isAllowed(user) {
  const rows = await user.rights();
  return rows.includes('write');
}

function mayWrite(user) {
  if (isAllowed(user)) { // EXPECT JS-ACC-13
    return user.id;
  }
  return `state: ${readState()}`; // EXPECT JS-PRM-02
}

app.get('/state', async (req, res) => { // EXPECT JS-PRM-03
  res.json(await readState());
});

async function readState() {
  return JSON.parse(await fs.promises.readFile('/var/lib/hmi/state.json', 'utf8'));
}

async function take(count, device) {
  const now = stock;
  await device.confirm(count);
  stock = now - count; // EXPECT JS-PRM-04
}

async function levelOf(host) {
  const answer = await fetch(`https://${host}/level`); // EXPECT JS-NET-03
  if (!answer.ok) {
    throw new Error(`level: ${answer.status}`);
  }
  return answer.json();
}

async function guarded(value) {
  try {
    return save(value); // EXPECT JS-PRM-06
  } catch (err) {
    return null;
  }
}

function openValve(valve) {
  return new Promise((resolve) => {
    if (!valve.ready) { // EXPECT JS-PRM-07
      return;
    }
    valve.open(resolve);
  });
}

function readTwice(device) {
  return new Promise(async (resolve) => { // EXPECT JS-PRM-08
    resolve(await device.read());
  });
}

async function quiet(device) {
  try {
    await device.stop();
  } catch (err) {} // EXPECT JS-PRM-09
}

async function stopAll(pump, valve) {
  await Promise.all([pump.stop(), valve.close()]); // EXPECT JS-PRM-10
}

app.post('/import', async (req, res, next) => { // EXPECT JS-ACC-01
  try {
    await Promise.all(req.body.rows.map((row) => save(row))); // EXPECT JS-PRM-11
    return res.sendStatus(204);
  } catch (err) {
    return next(err);
  }
});

function chain(device) {
  return device.open().then(() => {
    device.reset().then(() => device.ready()); // EXPECT JS-PRM-12
  }).then(() => device.start());
}

async function both(device, done) {
  try {
    const value = await device.read();
    done(null, value);
  } catch (err) {
    done(err); // EXPECT JS-PRM-13
  }
}

async function opened(valve) {
  await new Promise((resolve) => { // EXPECT JS-PRM-05
    valve.once('open', resolve);
  });
}

function readConfig(done) {
  fs.readFile('/etc/hmi.json', 'utf8', (err, text) => { // EXPECT JS-PRM-14
    done(text.length);
  });
}

async function forever(device) {
  for (;;) {
    try { // EXPECT JS-PRM-15
      return await device.connect();
    } catch (err) {
      device.failed(err);
    }
  }
}

app.get('/trend', (req, res, next) => {
  if (!req.query.tag) {
    next(new Error('tag is missing')); // EXPECT JS-PRM-16
  }
  res.json({ tag: String(req.query.tag) });
});

module.exports = { app, store, mayWrite, take, levelOf, guarded, openValve, readTwice, quiet, stopAll, chain, both, opened, readConfig, forever, EventEmitter };
