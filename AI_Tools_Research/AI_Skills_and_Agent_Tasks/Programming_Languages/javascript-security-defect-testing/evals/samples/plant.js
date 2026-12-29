'use strict';
// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
const express = require('express');
const helmet = require('helmet');
const mqtt = require('mqtt');
const ModbusRTU = require('modbus-serial');
const { OPCUAClient, OPCUACertificateManager, MessageSecurityMode, SecurityPolicy } = require('node-opcua');
const snmp = require('net-snmp');
const { Gpio } = require('onoff');
const OpenAI = require('openai');

const app = express();
app.use(helmet());
app.use(express.json({ limit: '10kb' }));
app.use(require('./auth').required);

const plc = new ModbusRTU();
const addresses = { guardBypass: 4100 };
const heater = new Gpio(17, 'out');
const pump = new Gpio(18, 'out');

const ua = OPCUAClient.create({ securityMode: MessageSecurityMode.None, securityPolicy: SecurityPolicy.None }); // EXPECT JS-PRT-01
const store = new OPCUACertificateManager({ automaticallyAcceptUnknownCertificate: true }); // EXPECT JS-PRT-02
const bus = mqtt.connect('mqtt://broker.plant.example'); // EXPECT JS-PRT-03
bus.on('error', (err) => process.stderr.write(err.message));

bus.on('message', (topic, payload) => { // EXPECT JS-PRT-04
  plc.writeRegister(100, Number(payload.toString())); // EXPECT JS-SAF-03 JS-NUM-03 JS-PRM-01
});

app.get('/register', async (req, res, next) => {
  try {
    const answer = await plc.readHoldingRegisters(req.body.address, 1); // EXPECT JS-PRT-05
    return res.json({ value: answer.data[0] });
  } catch (err) {
    return next(err);
  }
});

function totalOf(answer) {
  return answer.data[0] * 65536 + answer.data[1]; // EXPECT JS-PRT-06
}

function levelOf(show) {
  plc.readHoldingRegisters(0, 2, (err, answer) => { // EXPECT JS-PRT-07 JS-PRM-14
    show(answer.data[1]);
  });
}

async function readAll() {
  return Promise.all([plc.readHoldingRegisters(0, 10), plc.readCoils(0, 8)]); // EXPECT JS-PRT-08
}

plc.on('close', () => plc.connectTCP('192.0.2.10', { port: 502 })); // EXPECT JS-PRT-10

const session = snmp.createSession('192.0.2.20', 'private'); // EXPECT JS-PRT-11

const commands = mqtt.connect('mqtts://broker.plant.example', { username: 'hmi', password: process.env.MQTT_PASSWORD });
commands.on('error', (err) => process.stderr.write(err.message));
commands.on('message', (topic, payload) => { // EXPECT JS-PRT-12
  if (topic === 'plant/pump/cmd' && payload.toString() === 'stop') {
    pump.writeSync(0);
  }
});

async function heat(seconds) {
  heater.writeSync(1); // EXPECT JS-SAF-01
  await new Promise((resolve) => { setTimeout(resolve, seconds * 1000); });
  heater.writeSync(0);
}

function alarmWhen(on) {
  process.stdout.write(on ? 'alarm' : 'ok');
}

function control(reading) {
  const temperature = reading.temperature || 0; // EXPECT JS-SAF-02
  alarmWhen(temperature > 90);
  heater.writeSync(temperature < 60 ? 1 : 0);
}

function bypassGuard() {
  return plc.writeCoil(addresses.guardBypass, true); // EXPECT JS-SAF-04
}

function pidStart(pid) {
  setInterval(() => { // EXPECT JS-SAF-05
    heater.writeSync(pid.update(pid.read()) > 0 ? 1 : 0);
  }, 50);
}

function tooHot(temperature, maxLimit) {
  if (!(temperature > maxLimit)) { // EXPECT JS-SAF-06
    return false;
  }
  return true;
}

function startPump() {
  const on = 1;
  pump.writeSync(on); // EXPECT JS-SAF-07
  return 'running';
}

pump.writeSync(1); // EXPECT JS-SAF-08

const limits = { high: 90 };
app.post('/limits', (req, res) => {
  const high = Number(req.body.high);
  if (!(high > 0 && high < 100)) {
    return res.sendStatus(400);
  }
  limits.high = Number(req.body.high); // EXPECT JS-SAF-09 JS-NUM-03
  return res.sendStatus(204);
});

async function advise(question) {
  const ai = new OpenAI();
  const answer = await ai.chat.completions.create({ model: 'x', messages: [{ role: 'user', content: question }] });
  await plc.writeRegister(40, Number(answer.choices[0].message.content)); // EXPECT JS-SAF-10
}

module.exports = { app, ua, store, totalOf, levelOf, readAll, session, heat, control, bypassGuard, pidStart, tooHot, startPump, limits, advise };
