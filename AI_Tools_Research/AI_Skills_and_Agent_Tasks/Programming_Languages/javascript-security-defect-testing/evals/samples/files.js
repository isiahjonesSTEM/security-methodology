'use strict';
// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const express = require('express');
const helmet = require('helmet');
const multer = require('multer');
const AdmZip = require('adm-zip');
const libxmljs = require('libxmljs');
const Ajv = require('ajv');
const yaml = require('yaml');
const serialize = require('node-serialize');

const app = express();
app.use(helmet());
app.use(require('./auth').required);

function unpack(file, target) {
  const zip = new AdmZip(file);
  for (const entry of zip.getEntries()) {
    fs.writeFileSync(path.join(target, entry.entryName), entry.getData()); // EXPECT JS-FIL-03
  }
}

function inflate(body, done) {
  zlib.gunzip(body, done); // EXPECT JS-FIL-04
}

const storage = multer.diskStorage({
  destination: '/srv/uploads',
  filename: (req, file, done) => done(null, file.originalname), // EXPECT JS-FIL-05
});
const upload = multer({ storage }); // EXPECT JS-NET-05

function createIfMissing(file) {
  if (!fs.existsSync(file)) { // EXPECT JS-FIL-06
    fs.writeFileSync(file, '{}', { flag: 'w' });
  }
}

function openToAll(file) {
  fs.chmodSync(file, 0o777); // EXPECT JS-FIL-07
}

function scratch(text) {
  fs.writeFileSync('/tmp/report.txt', text); // EXPECT JS-FIL-08
}

app.get('/shared', (req, res) => {
  const full = path.resolve('/srv/share', String(req.query.name));
  if (!full.startsWith('/srv/share' + path.sep)) {
    return res.sendStatus(400);
  }
  return fs.readFile(full, 'utf8', (err, text) => { // EXPECT JS-FIL-10
    if (err) {
      return res.sendStatus(404);
    }
    return res.type('text/plain').send(text);
  });
});

function saveSettings(settings) {
  fs.writeFileSync('/etc/hmi/settings.json', JSON.stringify(settings)); // EXPECT JS-FIL-11
}

app.post('/order', express.text({ limit: '10kb' }), (req, res) => {
  const order = JSON.parse(req.body); // EXPECT JS-PAR-01
  res.json({ id: order.id });
});

app.post('/recipe', express.text({ limit: '10kb' }), (req, res) => {
  let recipe;
  try {
    recipe = JSON.parse(req.body); // EXPECT JS-PAR-02
  } catch (err) {
    return res.sendStatus(400);
  }
  return res.json({ steps: recipe.steps.length });
});

app.post('/restore', express.text({ limit: '10kb' }), (req, res) => {
  const state = serialize.unserialize(req.body); // EXPECT JS-PAR-03
  res.json({ keys: Object.keys(state) });
});

app.post('/xml', express.text({ limit: '10kb' }), (req, res) => {
  const doc = libxmljs.parseXml(req.body, { noent: true }); // EXPECT JS-PAR-04
  res.json({ root: doc.root().name() });
});

app.post('/yaml', express.text({ limit: '10kb' }), (req, res) => {
  const doc = yaml.parse(req.body, { maxAliasCount: -1 }); // EXPECT JS-PAR-05
  res.json({ ok: Boolean(doc) });
});

const ajv = new Ajv({ allErrors: true }); // EXPECT JS-PAR-06

app.get('/names', (req, res) => {
  const name = req.query.name.trim(); // EXPECT JS-PAR-07
  res.json({ name });
});

module.exports = { app, unpack, inflate, upload, createIfMissing, openToAll, scratch, saveSettings, ajv };
