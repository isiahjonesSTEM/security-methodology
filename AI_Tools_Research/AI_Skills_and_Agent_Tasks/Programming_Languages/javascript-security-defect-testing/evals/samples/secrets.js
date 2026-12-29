'use strict';
// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
const crypto = require('crypto');
const https = require('https');
const tls = require('tls');
const nodemailer = require('nodemailer');
const CryptoJS = require('crypto-js');

const agent = new https.Agent({ rejectUnauthorized: false }); // EXPECT JS-TLS-01
const loose = { checkServerIdentity: () => undefined }; // EXPECT JS-TLS-02
const old = { minVersion: 'TLSv1' }; // EXPECT JS-TLS-03

function serve(options) {
  const server = tls.createServer({ ...options, requestCert: true, rejectUnauthorized: false }); // EXPECT JS-TLS-04
  server.on('error', () => server.close());
  return server;
}

const mail = nodemailer.createTransport({ host: 'mail.plant.example', port: 587, secure: false, ignoreTLS: true }); // EXPECT JS-TLS-05

function newToken() {
  return Math.random().toString(36); // EXPECT JS-CRY-01
}

function signatureOf(text) {
  return crypto.createHash('md5').update(text).digest('hex'); // EXPECT JS-CRY-02
}

function encrypt(key, text) {
  const iv = Buffer.alloc(16);
  const cipher = crypto.createCipheriv('aes-256-cbc', key, iv); // EXPECT JS-CRY-03 JS-CRY-06
  return Buffer.concat([cipher.update(text), cipher.final()]);
}

const DISK_KEY = Buffer.from('0123456789abcdef0123456789abcdef'); // EXPECT JS-CRY-04

function oldEncrypt(text) {
  return CryptoJS.AES.encrypt(text, 'plant').toString(); // EXPECT JS-CRY-05
}

const pair = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 }); // EXPECT JS-CRY-07

function pin() {
  return crypto.randomBytes(1)[0] % 10; // EXPECT JS-CRY-09
}

const password = 'Winter2024!'; // EXPECT JS-SEC-01
const signing = process.env.SIGNING_KEY || 'change-me'; // EXPECT JS-SEC-02
const database = 'postgres://hmi:plant22@db.plant.example/hmi'; // EXPECT JS-SEC-04

function login(user) {
  console.info('login', user.password); // EXPECT JS-LOG-01
}

function trace(value) {
  debugger; // EXPECT JS-LOG-03
  return value;
}

module.exports = { agent, loose, old, serve, mail, newToken, signatureOf, encrypt, DISK_KEY, oldEncrypt, pair, pin, password, signing, database, login, trace };
