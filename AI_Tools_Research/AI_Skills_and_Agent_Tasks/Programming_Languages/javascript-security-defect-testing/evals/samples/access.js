'use strict';
// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
const crypto = require('crypto');
const express = require('express');
const helmet = require('helmet');
const session = require('express-session');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcrypt');
const users = require('./users');

const app = express();
app.use(helmet());
app.use(express.json({ limit: '10kb' }));
app.use(session({ secret: 'plant', resave: false, saveUninitialized: false, cookie: { httpOnly: true, secure: true, sameSite: 'lax' } })); // EXPECT JS-ACC-15

app.post('/pump/start', (req, res) => { // EXPECT JS-ACC-01
  users.startPump();
  res.sendStatus(204);
});

function loginOld(name, password) {
  return name === 'service' && password === 'service1'; // EXPECT JS-ACC-02
}

function whoIs(req) {
  return jwt.decode(req.headers.authorization); // EXPECT JS-ACC-03
}

function checked(token) {
  return jwt.verify(token, process.env.JWT_KEY); // EXPECT JS-ACC-04
}

function tokenFor(user) {
  return jwt.sign({ sub: user.id }, process.env.JWT_KEY); // EXPECT JS-ACC-05
}

app.get('/language', (req, res) => {
  res.cookie('sid', users.newId(), { path: '/' }); // EXPECT JS-ACC-06
  res.sendStatus(204);
});

app.post('/login', async (req, res, next) => { // EXPECT JS-ACC-07 JS-NET-11
  try {
    const user = await users.byName(String(req.body.name));
    if (!user || !(await bcrypt.compare(String(req.body.password), user.hash))) {
      return res.sendStatus(401); // EXPECT JS-LOG-04
    }
    req.session.user = user.id;
    return res.sendStatus(204);
  } catch (err) {
    return next(err);
  }
});

app.use(cors({ origin: true, credentials: true })); // EXPECT JS-ACC-09

const requireLogin = require('./auth').required;

app.get('/orders/:id', requireLogin, async (req, res, next) => { // EXPECT JS-ACC-10
  try {
    const order = await users.orders.findById(req.params.id);
    res.json(order);
  } catch (err) {
    next(err);
  }
});

function hashOf(password) {
  return crypto.createHash('sha256').update(password).digest('hex'); // EXPECT JS-ACC-11
}

function goodKey(req) {
  return req.headers['x-api-key'] === process.env.API_KEY; // EXPECT JS-ACC-12
}

module.exports = { app, loginOld, whoIs, checked, tokenFor, hashOf, goodKey };
