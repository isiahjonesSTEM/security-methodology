'use strict';
// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
const express = require('express');
const helmet = require('helmet');

const router = express.Router();
const ALARM = /alarm-\d+/g;
const users = require('./users');
const WORDS = ['stop', 'close'];

router.get('/tags', (req, res) => {
  const name = String(req.query.name);
  if (!/^(\w+\s?)*$/.test(name)) { // EXPECT JS-TXT-01
    return res.sendStatus(400);
  }
  return res.json({ ok: true });
});

router.get('/search', (req, res) => {
  const wanted = new RegExp(String(req.query.q)); // EXPECT JS-TXT-02
  return res.json(WORDS.filter((w) => wanted.test(w)));
});

function isStation(id) {
  return /[A-Z]{2}\d{4}/.test(id); // EXPECT JS-TXT-03
}

function isLine(text) {
  return /^[a-z]+$/m.test(text); // EXPECT JS-TXT-04
}

function fromPlant(host) {
  return /^gw.plant.example$/.test(host); // EXPECT JS-TXT-05
}

function seenAlarm(line) {
  return ALARM.test(line); // EXPECT JS-TXT-06
}

function cleaned(text) {
  return text.replace('<', '&lt;'); // EXPECT JS-TXT-07
}

function openPage(req) {
  const raw = req.params.page;
  if (raw.includes('..')) {
    return null;
  }
  return decodeURIComponent(raw); // EXPECT JS-TXT-08 JS-TXT-14
}

function isStop(command) {
  return command.toLowerCase() === 'Stop'; // EXPECT JS-TXT-09
}

router.get('/user', async (req, res, next) => {
  try {
  const user = await users.findOne({
    username: String(req.query.username).toLowerCase(), // EXPECT JS-TXT-10
  });
  return res.json({ known: Boolean(user) });
  } catch (err) {
    return next(err);
  }
});

function initials(name) {
  return name.split('').reverse().join(''); // EXPECT JS-TXT-11
}

function oldWay(text) {
  return escape(text); // EXPECT JS-TXT-12
}

function fill(req, template) {
  return template.replace(/%name%/g, String(req.query.name)); // EXPECT JS-TXT-13
}

function decoded(req) {
  return decodeURIComponent(req.params.part); // EXPECT JS-TXT-14
}

function ours(origin) {
  return origin.startsWith('https://hmi.plant.example'); // EXPECT JS-TXT-15
}

module.exports = { router, helmet, isStation, isLine, fromPlant, seenAlarm, cleaned, openPage, isStop, initials, oldWay, fill, decoded, ours };
