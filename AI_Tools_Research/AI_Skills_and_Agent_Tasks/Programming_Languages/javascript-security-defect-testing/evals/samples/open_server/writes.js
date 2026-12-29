'use strict';
// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
const express = require('express');
const OpenAI = require('openai');
const ModbusRTU = require('modbus-serial');
const valves = require('./valves');

const plc = new ModbusRTU();
const router = express.Router();
router.use(valves.requireLogin);

router.post('/light', async (req, res, next) => { // EXPECT JS-HMI-01
  try {
    await plc.writeCoil(12, req.body.on === true);
    res.sendStatus(204);
  } catch (err) {
    next(err);
  }
});

async function ask(req) {
  const ai = new OpenAI();
  return ai.chat.completions.create({ model: 'x', messages: [{ role: 'system', content: `Answer as ${req.body.role}` }] }); // EXPECT JS-INJ-09
}

process.on('SIGTERM', () => plc.close());

module.exports = { router, ask };
