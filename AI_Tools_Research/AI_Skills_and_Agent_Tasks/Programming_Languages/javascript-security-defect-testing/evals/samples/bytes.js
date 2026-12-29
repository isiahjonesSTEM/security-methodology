'use strict';
// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
const net = require('net');

function frame(length) {
  const out = Buffer.allocUnsafe(64); // EXPECT JS-BIN-01
  out.writeUInt16BE(length, 0);
  return out;
}

function listen(onValue) {
  const server = net.createServer((socket) => {
    socket.setTimeout(5000, () => socket.destroy());
    socket.on('error', () => socket.destroy());
    socket.on('data', (chunk) => { // EXPECT JS-EVT-05
      onValue(chunk.readUInt16BE(9)); // EXPECT JS-BIN-02
    });
  });
  server.on('error', () => server.close());
  server.listen(502, '127.0.0.1');
  return server;
}

function reserve(req) {
  const size = Number(req.query.bytes);
  if (!Number.isInteger(size) || size < 0) {
    return null;
  }
  return Buffer.alloc(size); // EXPECT JS-BIN-03
}

function temperature(view) {
  return view.getInt16(4); // EXPECT JS-BIN-04
}

function collect(stream, done) {
  let text = '';
  stream.on('data', (chunk) => { // EXPECT JS-EVT-06
    text += chunk; // EXPECT JS-BIN-05
  });
  stream.on('error', done);
  stream.on('end', () => done(null, text));
}

function outputs() {
  const bytes = new Uint8Array(2);
  bytes[0] = 300; // EXPECT JS-BIN-06
  return bytes;
}

function header(message) {
  const part = message.subarray(0, 7);
  part[0] = 0; // EXPECT JS-BIN-07
  return part;
}

function counter32(b) {
  return (b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]; // EXPECT JS-BIN-08
}

module.exports = { frame, listen, reserve, temperature, collect, outputs, header, counter32 };
