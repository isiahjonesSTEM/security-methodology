'use strict';
// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
const express = require('express');
const helmet = require('helmet');
const bcrypt = require('bcrypt');
const users = require('./users');

const app = express();
app.use(helmet());
app.use(express.json({ limit: '10kb' }));

app.post('/login', async (req, res, next) => { // EXPECT JS-NET-11
  try {
    const user = await users.byName(String(req.body.name));
    const good = user && await bcrypt.compare(String(req.body.password), user.hash);
    if (!good) {
      users.audit('login refused');
      return res.sendStatus(401);
    }
    return req.session.regenerate(() => res.sendStatus(204));
  } catch (err) {
    return next(err);
  }
});

module.exports = { app };
