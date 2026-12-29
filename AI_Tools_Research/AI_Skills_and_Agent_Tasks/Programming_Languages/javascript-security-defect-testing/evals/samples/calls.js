'use strict';
// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
const http = require('http');
const net = require('net');
const express = require('express');
const helmet = require('helmet');
const { createProxyMiddleware } = require('http-proxy-middleware');

const app = express();
app.use(helmet());
app.use(require('./auth').required);

app.get('/fetch', async (req, res, next) => {
  try {
    const answer = await fetch(String(req.query.url), { signal: AbortSignal.timeout(3000) }); // EXPECT JS-NET-01
    res.json({ status: answer.status });
  } catch (err) {
    next(err);
  }
});

app.get('/camera', async (req, res, next) => {
  const url = String(req.query.url);
  if (url.includes('localhost') || url.includes('127.0.0.1')) { // EXPECT JS-TXT-15
    return res.sendStatus(400);
  }
  try {
    const answer = await fetch(url, { signal: AbortSignal.timeout(3000) }); // EXPECT JS-NET-02
    return res.json({ status: answer.status });
  } catch (err) {
    return next(err);
  }
});

function ask(host) {
  const socket = net.connect(502, host); // EXPECT JS-NET-03
  socket.on('error', () => socket.destroy());
  socket.end('x');
}

app.listen(3000); // EXPECT JS-NET-04

app.use(express.json({ limit: '1gb' })); // EXPECT JS-NET-05

const server = http.createServer(app);
server.on('error', () => server.close());
server.requestTimeout = 0; // EXPECT JS-NET-06

async function trend() {
  const answer = await fetch('http://historian.plant.example/api', { signal: AbortSignal.timeout(3000) }); // EXPECT JS-NET-07
  return answer.ok ? answer.json() : [];
}

const loose = http.createServer({ insecureHTTPParser: true }, app); // EXPECT JS-NET-08
loose.on('error', () => loose.close());

app.use('/proxy', createProxyMiddleware({ router: (req) => req.query.target, changeOrigin: true })); // EXPECT JS-NET-09

module.exports = { app, ask, server, trend, loose };
