// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
const params = new URLSearchParams(window.location.search);

document.getElementById('name').innerHTML = params.get('name'); // EXPECT JS-DOM-01
document.getElementById('link').href = params.get('next'); // EXPECT JS-DOM-04

const row = document.getElementById('row');
if (row) {
  row.setAttribute(params.get('field'), params.get('text')); // EXPECT JS-DOM-10
}

function cleanHtml(text) {
  return text.replace(/<script>/gi, ''); // EXPECT JS-DOM-09
}

const config = window.hmiConfig || { url: '/api' }; // EXPECT JS-DOM-08
const loader = document.createElement('script');
loader.src = config.url;
document.head.append(loader);

window.addEventListener('message', (event) => { // EXPECT JS-BRW-01
  document.title = event.data.title;
});

function tellParent(state) {
  window.parent.postMessage({ state }, '*'); // EXPECT JS-BRW-02
}

function keep(token) {
  localStorage.setItem('token', token); // EXPECT JS-BRW-03
}

function removeUser(id) {
  if (localStorage.getItem('role') === 'admin') { // EXPECT JS-BRW-11
    fetch(`/users/${encodeURIComponent(id)}`, { method: 'DELETE' }).then(done).catch(done);
  }
}

function done() {
  document.body.dataset.state = 'done';
}

window.hmi = { cleanHtml, tellParent, keep, removeUser };
