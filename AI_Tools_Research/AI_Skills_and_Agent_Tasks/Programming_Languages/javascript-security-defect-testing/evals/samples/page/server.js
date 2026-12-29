'use strict';
// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
const express = require('express');
const helmet = require('helmet');
const { WebSocketServer } = require('ws');

const app = express();
app.use(helmet());

app.get('/state', (req, res) => {
  const state = JSON.stringify({ line: req.query.line });
  res.type('html').send(`<script>window.state = ${state}</script>`); // EXPECT JS-DOM-07
});

app.get('/theme', (req, res) => {
  res.send(`<style>body { color: ${req.query.color} }</style>`); // EXPECT JS-DOM-06
});

const wss = new WebSocketServer({ port: 8081, host: '127.0.0.1' }); // EXPECT JS-BRW-07 JS-NET-05
wss.on('error', () => wss.close());

module.exports = { app, wss };
