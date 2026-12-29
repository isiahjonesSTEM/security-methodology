'use strict';
// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
const fs = require('fs');
const http = require('http');
const crypto = require('crypto');
const modbus = require('jsmodbus');

const limits = {};
fs.readFile('/etc/plant/limits.json', 'utf8', (err, text) => {
  if (err) {
    throw err; // EXPECT JS-ERR-01
  }
  Object.assign(limits, JSON.parse(text));
});

const server = http.createServer((req, res) => {
  const page = fs.readFileSync('/srv/hmi/index.html'); // EXPECT JS-RES-02
  res.end(page);
});
server.on('error', () => server.close());
server.listen(8080, '127.0.0.1');

module.exports = { limits, server, crypto, modbus };
