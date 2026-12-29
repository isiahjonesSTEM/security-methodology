// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
const socket = new WebSocket(`wss://${location.host}/tags`); // EXPECT JS-HMI-05 JS-EVT-01

socket.onmessage = (event) => {
  const tag = JSON.parse(event.data); // EXPECT JS-PAR-01
  document.getElementById('level').textContent = tag.value; // EXPECT JS-HMI-04
  document.getElementById('unit').innerHTML = tag.unit; // EXPECT JS-HMI-06
};

function startPump() {
  socket.send(JSON.stringify({ tag: 'pump', value: true })); // EXPECT JS-HMI-02
}

function sendSpeed(input) {
  if (window.confirm('Change the speed?')) {
    socket.send(JSON.stringify({ tag: 'speed', value: input.value })); // EXPECT JS-HMI-03
  }
}

document.addEventListener('input', (event) => {
  const value = Math.min(100, Math.max(0, event.target.valueAsNumber));
  socket.send(JSON.stringify({ tag: 'opening', value })); // EXPECT JS-HMI-09 JS-HMI-02
});

function toEngineering(level) {
  return level / 10;
}

function toRaw(level) {
  return level * 100; // EXPECT JS-HMI-10
}

function runScript(widget) {
  return new Function('tag', widget.expression)(null); // EXPECT JS-HMI-07
}

window.panel = { startPump, sendSpeed, toEngineering, toRaw, runScript };
