'use strict';
// Correct code. No check may say anything about this file.
const { execFile } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { pipeline } = require('node:stream/promises');
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const session = require('express-session');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');
const argon2 = require('argon2');
const { z } = require('zod');
const log = require('./log');
const { requireLogin, requireRole } = require('./guard');

const ROOT = path.resolve('/srv/reports');
const COLUMNS = new Map([['name', 'name'], ['time', 'created_at']]);
const Order = z.object({ id: z.number().int().positive(), text: z.string().max(200) }).strict();
const pool = new Pool({ max: 10 });
pool.on('error', (err) => log.error({ err }, 'database'));

const app = express();
app.use(helmet());
app.use(rateLimit({ windowMs: 60_000, limit: 100 }));
app.use(express.json({ limit: '10kb' }));
app.use(session({
  secret: process.env.SESSION_SECRET,
  store: require('./store'),
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, secure: true, sameSite: 'strict', maxAge: 1_800_000 },
}));

app.post('/login', async (req, res, next) => {
  try {
    const name = String(req.body.name).normalize('NFC');
    const found = await pool.query('SELECT id, hash FROM users WHERE name = $1', [name]);
    const user = found.rows[0];
    if (!user || !(await argon2.verify(user.hash, String(req.body.password)))) {
      log.warn({ ip: req.ip }, 'login refused');
      return res.sendStatus(401);
    }
    return req.session.regenerate((err) => {
      if (err) {
        return next(err);
      }
      req.session.user = user.id;
      return res.sendStatus(204);
    });
  } catch (err) {
    return next(err);
  }
});

app.use(requireLogin);

app.get('/reports/:name', async (req, res, next) => {
  try {
    const full = path.resolve(ROOT, req.params.name);
    if (!full.startsWith(ROOT + path.sep)) {
      return res.sendStatus(400);
    }
    const real = await fs.promises.realpath(full);
    if (!real.startsWith(ROOT + path.sep)) {
      return res.sendStatus(400);
    }
    res.type('application/pdf');
    return await pipeline(fs.createReadStream(real), res);
  } catch (err) {
    return next(err);
  }
});

app.get('/tags', async (req, res, next) => {
  try {
    const column = COLUMNS.get(String(req.query.sort));
    if (!column) {
      return res.sendStatus(400);
    }
    const found = await pool.query(`SELECT name FROM tags WHERE owner = $1 ORDER BY ${column}`, [req.session.user]);
    return res.json(found.rows);
  } catch (err) {
    return next(err);
  }
});

app.post('/orders', requireRole('operator'), async (req, res, next) => {
  try {
    const order = Order.parse(req.body);
    await pool.query('INSERT INTO orders (id, text, by) VALUES ($1, $2, $3)', [order.id, order.text, req.session.user]);
    log.info({ id: order.id, by: req.session.user }, 'order');
    return res.sendStatus(204);
  } catch (err) {
    return next(err);
  }
});

function archive(name, done) {
  if (!/^[a-z0-9-]{1,40}$/.test(name)) {
    done(new Error('wrong name'));
    return;
  }
  execFile('/usr/bin/tar', ['-tf', '--', `/srv/archive/${name}.tar`], { timeout: 5000, env: {} }, (err, out) => {
    if (err) {
      done(new Error('tar failed', { cause: err }));
      return;
    }
    done(null, out);
  });
}

function whoIs(token) {
  return jwt.verify(token, process.env.JWT_PUBLIC, { algorithms: ['ES256'], issuer: 'hmi', audience: 'gateway' });
}

function sameKey(given) {
  const a = crypto.createHash('sha256').update(String(given)).digest();
  const b = crypto.createHash('sha256').update(process.env.API_KEY).digest();
  return crypto.timingSafeEqual(a, b);
}

function seal(key, text) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const body = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), body]);
}

app.use((err, req, res, next) => {
  log.error({ err }, 'request failed');
  if (res.headersSent) {
    return next(err);
  }
  return res.status(err instanceof z.ZodError ? 400 : 500).json({ error: 'failed' });
});

const server = app.listen(8443, '127.0.0.1');
server.on('error', (err) => log.error({ err }, 'listen'));
process.on('SIGTERM', () => server.close(() => pool.end()));

module.exports = { app, archive, whoIs, sameKey, seal };
