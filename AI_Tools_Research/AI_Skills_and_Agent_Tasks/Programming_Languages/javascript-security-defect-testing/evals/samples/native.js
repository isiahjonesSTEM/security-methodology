'use strict';
// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
const fs = require('fs');
const koffi = require('koffi');
const express = require('express');
const helmet = require('helmet');

const app = express();
app.use(helmet());
app.use(require('./auth').required);
const addon = require('./build/Release/filter.node'); // EXPECT JS-NAT-01

app.get('/filter', (req, res) => {
  res.json({ value: addon.filter(req.query.samples) }); // EXPECT JS-NAT-02
});

app.get('/library', (req, res) => {
  const lib = koffi.load(String(req.query.name)); // EXPECT JS-NAT-03 JS-NAT-01
  res.json({ ok: Boolean(lib) });
});

async function start() {
  const imports = { env: { read: fs.readFileSync } };
  const bytes = await fs.promises.readFile('/opt/plant/filter.wasm');
  return WebAssembly.instantiate(bytes, { env: { read: fs.readFileSync, ...imports.env } }); // EXPECT JS-NAT-04
}

async function remote(name) {
  return eval(await (await fetch(`https://cdn.plant.example/${Number(name)}.js`, { signal: AbortSignal.timeout(1000) })).text()); // EXPECT JS-COD-08 JS-ERR-09 JS-COD-01
}

function run(options) {
  if (options.shell) { // EXPECT JS-PRO-05
    return 'shell';
  }
  return 'direct';
}

module.exports = { app, start, remote, run };
