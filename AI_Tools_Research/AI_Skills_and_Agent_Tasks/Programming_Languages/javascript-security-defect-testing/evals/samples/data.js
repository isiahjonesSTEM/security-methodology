'use strict';
// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
const express = require('express');
const helmet = require('helmet');
const mysql = require('mysql2');
const { MongoClient } = require('mongodb');
const { Sequelize } = require('sequelize');
const { createClient } = require('redis');
const ldap = require('ldapjs');
const xpath = require('xpath');
const nodemailer = require('nodemailer');

const app = express();
app.use(helmet());
app.use(express.json({ limit: '100kb' }));
app.use(require('./auth').required);
const db = mysql.createConnection({ host: 'db', ssl: { rejectUnauthorized: true } });
db.on('error', (err) => process.stderr.write(err.message));
const sequelize = new Sequelize(process.env.DATABASE);
const Tag = sequelize.define('tag', {});
const users = new MongoClient(process.env.MONGO).db('plant').collection('users');
const redis = createClient({ url: process.env.REDIS });
redis.on('error', (err) => process.stderr.write(err.message));

app.get('/batches', (req, res, next) => {
  db.query(`SELECT * FROM batches WHERE line = '${req.query.line}'`, (err, rows) => { // EXPECT JS-SQL-01
    if (err) {
      return next(err);
    }
    return res.json(rows);
  });
});

app.post('/find', async (req, res, next) => {
  try {
    const user = await users.findOne({ badge: req.body.badge }); // EXPECT JS-SQL-02
    res.json({ found: Boolean(user) });
  } catch (err) {
    next(err);
  }
});

app.get('/where', async (req, res, next) => {
  try {
    const rows = await users.find({ $where: `this.shift == '${req.query.shift}'` }).toArray(); // EXPECT JS-SQL-03
    res.json(rows);
  } catch (err) {
    next(err);
  }
});

app.get('/raw', async (req, res, next) => {
  try {
    const rows = await Tag.findAll({ where: sequelize.literal(`name = '${req.query.name}'`) }); // EXPECT JS-SQL-04
    res.json(rows);
  } catch (err) {
    next(err);
  }
});

app.get('/sorted', (req, res, next) => {
  db.query(`SELECT * FROM tags ORDER BY ${req.query.column}`, (err, rows) => { // EXPECT JS-SQL-05
    if (err) {
      return next(err);
    }
    return res.json(rows);
  });
});

app.post('/session', (req, res, next) => {
  db.query('SELECT id FROM users WHERE badge = ?', [req.body.badge], (err, rows) => { // EXPECT JS-SQL-06
    if (err) {
      return next(err);
    }
    return res.json(rows);
  });
});

async function move(connection, from, to) {
  await connection.beginTransaction(); // EXPECT JS-SQL-07
  await connection.query('UPDATE stock SET n = n - 1 WHERE id = ?', [from]);
  await connection.query('UPDATE stock SET n = n + 1 WHERE id = ?', [to]);
  await connection.commit();
}

app.get('/lua', async (req, res, next) => {
  try {
    const out = await redis.eval(`return redis.call('GET', '${req.query.key}')`); // EXPECT JS-SQL-08
    res.json({ out });
  } catch (err) {
    next(err);
  }
});

app.get('/language', (req, res) => {
  res.setHeader('Content-Language', req.query.language); // EXPECT JS-INJ-01
  res.sendStatus(204);
});

app.get('/go', (req, res) => {
  res.redirect(req.query.next); // EXPECT JS-INJ-02
});

app.get('/note', (req, res) => {
  console.info(`note from ${req.query.name}`); // EXPECT JS-INJ-03 JS-LOG-05
  res.sendStatus(204);
});

app.get('/directory', (req, res) => {
  const client = ldap.createClient({ url: 'ldaps://directory.plant.example' });
  client.on('error', () => res.sendStatus(500));
  client.search('ou=people,dc=plant', { filter: `(uid=${req.query.uid})` }, (err) => { // EXPECT JS-INJ-04
    res.json({ ok: !err });
  });
});

function nodeOf(req, doc) {
  return xpath.select(`//tag[@name='${req.query.name}']`, doc); // EXPECT JS-INJ-05
}

function toCsv(rows) {
  return rows.map((row) => row.join(';')).join('\n'); // EXPECT JS-INJ-06
}

app.post('/contact', async (req, res, next) => {
  try {
    const mail = nodemailer.createTransport({ host: 'mail', secure: true });
    await mail.sendMail({ from: 'hmi@plant.example', to: 'shift@plant.example', subject: `Report ${req.body.subject}`, text: 'see hmi' }); // EXPECT JS-INJ-07
    res.sendStatus(204);
  } catch (err) {
    next(err);
  }
});

function command(req) {
  return `{"tag": "${req.body.tag}", "value": 1}`; // EXPECT JS-INJ-08
}

module.exports = { app, nodeOf, toCsv, command, move };
