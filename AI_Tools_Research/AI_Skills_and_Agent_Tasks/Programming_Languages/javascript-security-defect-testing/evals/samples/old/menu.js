// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
var domain = require('domain'); // EXPECT JS-OLD-02
var button = document.getElementById('go');
if (button && button.attachEvent) {
  button.attachEvent('onclick', send); // EXPECT JS-OLD-03
}

function send() {
  var xhr = new XMLHttpRequest();
  xhr.open('POST', '/go', false); // EXPECT JS-OLD-06
  xhr.send();
}

function part(text) {
  return text.substr(2); // EXPECT JS-OLD-05
}

module.exports = { part: part, domain: domain };
