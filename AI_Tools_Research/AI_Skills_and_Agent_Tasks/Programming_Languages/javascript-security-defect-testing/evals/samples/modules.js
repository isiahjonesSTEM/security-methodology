// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
const express = require('express');
const helmet = require('helmet');
const partner = require('./partner'); // EXPECT JS-CLS-04
const { stopAll } = require('./partner');

const app = express();
app.use(helmet());
let currentUser = null;

function plan() {
  counterOfRuns = 1; // EXPECT JS-CLS-01
  return counterOfRuns;
}

function buttons(list) {
  for (var i = 0; i < list.length; i += 1) {
    setTimeout(() => partner.show(list[i]), 100); // EXPECT JS-CLS-02
  }
}

app.get('/me', (req, res) => {
  currentUser = req.query.user; // EXPECT JS-CLS-03
  setImmediate(() => res.json({ user: currentUser }));
});

function area(width, height) {
  return width * height;
}
const DOOR = area(2); // EXPECT JS-CLS-05

class Device {
  constructor(id) { this.id = id; }
}
class Valve extends Device {
  constructor(id) {
    this.open = false; // EXPECT JS-CLS-06
    super(id);
  }
}

const first = Device(1); // EXPECT JS-CLS-07

function show(Promise) { // EXPECT JS-CLS-08
  return Promise.name;
}

const LIMIT = 5;
function raise() {
  LIMIT = 6; // EXPECT JS-CLS-09
  return LIMIT;
}

const countAll = () => arguments.length; // EXPECT JS-CLS-10

function fileMode() {
  return 0644; // EXPECT JS-NUM-10
}

module.exports = { fileMode, app, plan, buttons, DOOR, Valve, first, show, raise, countAll, stopAll };
