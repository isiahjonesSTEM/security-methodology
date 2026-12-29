/* A very small page for scripts that expect a browser. It keeps what was written, and runs nothing of it. */
'use strict';

function Element(tag, id) {
  this.tagName = String(tag || 'div').toUpperCase();
  this.id = id || '';
  this.attributes = {};
  this.children = [];
  this.handlers = {};
  this.style = {};
  this.dataset = {};
  this.innerHTML = '';
  this.textContent = '';
  this.value = '';
  var names = {};
  this.classList = { add: function (n) { names[n] = true; }, remove: function (n) { delete names[n]; }, contains: function (n) { return Boolean(names[n]); }, toggle: function (n, on) { if (on === undefined ? !names[n] : on) { names[n] = true; } else { delete names[n]; } } };
}
Element.prototype.setAttribute = function (k, v) { this.attributes[k] = String(v); };
Element.prototype.getAttribute = function (k) { return Object.prototype.hasOwnProperty.call(this.attributes, k) ? this.attributes[k] : null; };
Element.prototype.append = Element.prototype.appendChild = function (c) { this.children.push(c); return c; };
Element.prototype.insertAdjacentHTML = function (where, html) { this.innerHTML += html; };
Element.prototype.remove = function () { this.removed = true; };
Element.prototype.addEventListener = function (type, f) { (this.handlers[type] = this.handlers[type] || []).push(f); };
Element.prototype.removeEventListener = function (type, f) { this.handlers[type] = (this.handlers[type] || []).filter(function (g) { return g !== f; }); };
Element.prototype.fire = function (type, event) {              /* run the handlers of an event */
  var e = event || {};
  e.type = type;
  e.target = e.target || this;
  e.preventDefault = e.preventDefault || function () {};
  if (typeof this['on' + type] === 'function') { this['on' + type](e); }
  return (this.handlers[type] || []).map(function (f) { return f(e); });
};

function store() {
  var all = {};
  return { getItem: function (k) { return Object.prototype.hasOwnProperty.call(all, k) ? all[k] : null; }, setItem: function (k, v) { all[k] = String(v); }, removeItem: function (k) { delete all[k]; }, clear: function () { all = {}; } };
}

module.exports = function (options) {
  var o = Array.isArray(options) ? { ids: options } : options || {};
  var elements = {};
  (o.ids || []).forEach(function (id) { elements[id] = new Element('div', id); });
  var url = new (global.URL || require('url').URL)(o.address || 'http://127.0.0.1/');
  var page = new Element('window');
  var document = new Element('document');
  document.body = new Element('body');
  document.head = new Element('head');
  document.cookie = '';
  document.title = '';
  document.written = '';
  document.write = function (t) { document.written += t; };
  document.getElementById = function (id) { return elements[id] || null; };
  document.querySelector = function (s) { return elements[String(s).replace(/^#/, '')] || null; };
  document.querySelectorAll = function () { return []; };
  document.createElement = function (tag) { return new Element(tag); };
  page.document = document;
  page.location = { href: url.href, search: url.search, hash: url.hash, host: url.host, origin: url.origin, pathname: url.pathname, protocol: url.protocol };
  page.localStorage = store();
  page.sessionStorage = store();
  page.elements = elements;
  ['document', 'location', 'localStorage', 'sessionStorage'].forEach(function (k) {
    Object.defineProperty(global, k, { value: page[k], configurable: true, writable: true });
  });
  Object.defineProperty(global, 'window', { value: page, configurable: true, writable: true });
  global.addEventListener = page.addEventListener.bind(page);
  return page;
};
