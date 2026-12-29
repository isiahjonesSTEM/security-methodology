'use strict';
// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
const { exec, execFile, spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const express = require('express');
const helmet = require('helmet');
const Handlebars = require('handlebars');
const jsonata = require('jsonata');
const _ = require('lodash');

const app = express();
app.use(helmet());
app.use(express.json({ limit: '100kb' }));
const auth = require('./auth');

app.use(auth.required);
const settings = {};
const handlers = { start: () => 'started', stop: () => 'stopped' };

app.get('/calc', (req, res) => {
  const value = eval(String(req.query.formula)); // EXPECT JS-COD-01
  res.json({ value });
});

app.post('/script', (req, res) => {
  const out = vm.runInNewContext(String(req.body.code), {}, { timeout: 100 }); // EXPECT JS-COD-02
  res.json({ out });
});

app.post('/report', (req, res) => {
  const make = Handlebars.compile(String(req.body.template)); // EXPECT JS-COD-03
  res.json({ text: make({ plant: 'A' }) });
});

app.get('/driver', (req, res) => {
  const driver = require(String(req.query.name)); // EXPECT JS-COD-04
  res.json({ version: driver.version });
});

app.post('/action', (req, res) => {
  const out = handlers[req.body.action](); // EXPECT JS-COD-05
  res.json({ out });
});

app.get('/page', (req, res) => {
  res.render('page', req.query); // EXPECT JS-COD-06
});

app.post('/expression', async (req, res, next) => {
  try {
    const value = await jsonata(String(req.body.expression)).evaluate({}); // EXPECT JS-COD-07
    res.json({ value });
  } catch (err) {
    next(err);
  }
});

app.get('/ping', (req, res) => {
  exec(`/usr/bin/ping -c 1 ${req.query.host}`, (err, out) => { // EXPECT JS-CMD-01
    res.json({ ok: !err, out });
  });
});

app.get('/archive', (req, res) => {
  execFile('/usr/bin/tar', ['-tf', String(req.query.name)], (err, out) => { // EXPECT JS-CMD-02
    res.json({ ok: !err, out });
  });
});

function converter(input) {
  execFile('./convert', [input], (err) => { // EXPECT JS-CMD-03
    if (err) {
      process.stderr.write(err.message);
    }
  });
}

app.get('/batch', (req, res) => {
  const job = spawn('C:\\plant\\report.bat', [String(req.query.day)]); // EXPECT JS-CMD-04
  job.on('error', () => res.sendStatus(500));
  job.on('close', (code) => res.json({ code }));
});

function backup() {
  execFile('/usr/bin/mysqldump', ['-u', 'backup', `-p${process.env.DB_PASSWORD}`, 'plant'], (err) => { // EXPECT JS-CMD-05
    if (err) {
      process.stderr.write(err.message);
    }
  });
}

function restartService() {
  exec('/usr/bin/systemctl restart hmi'); // EXPECT JS-CMD-06
}

app.post('/plugin', (req, res) => {
  const child = spawn('/opt/plugins/run', ['--', path.basename(String(req.body.name))], { env: process.env }); // EXPECT JS-CMD-07
  child.on('error', () => res.sendStatus(500));
  child.on('close', (code) => res.json({ code }));
});

app.post('/setting', (req, res) => {
  settings[req.body.group][req.body.name] = req.body.value; // EXPECT JS-PRO-01
  res.sendStatus(204);
});

function mergeInto(target, source) {
  for (const key of Object.keys(source)) {
    if (typeof source[key] === 'object' && source[key] !== null) {
      mergeInto(target[key], source[key]);
    } else {
      target[key] = source[key]; // EXPECT JS-PRO-02
    }
  }
  return target;
}

function setPath(target, dotted, value) {
  const keys = dotted.split('.');
  let at = target;
  while (keys.length > 1) {
    at = at[keys.shift()];
  }
  at[keys[0]] = value; // EXPECT JS-PRO-03
}

app.post('/preferences', (req, res) => {
  _.merge(settings, req.body); // EXPECT JS-PRO-04
  res.sendStatus(204);
});

app.get('/file', (req, res) => {
  fs.readFile(path.join('/srv/reports', String(req.query.name)), 'utf8', (err, text) => { // EXPECT JS-FIL-01
    if (err) {
      return res.sendStatus(404);
    }
    return res.type('text/plain').send(text);
  });
});

app.get('/checked', (req, res) => {
  const full = path.resolve('/srv/reports', String(req.query.name));
  if (!full.startsWith('/srv/reports')) {
    return res.sendStatus(400);
  }
  return res.sendFile(full); // EXPECT JS-FIL-02
});

app.get('/download', (req, res) => {
  res.sendFile(String(req.query.path)); // EXPECT JS-FIL-09
});

module.exports = { app, converter, backup, restartService, mergeInto, setPath };
