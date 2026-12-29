// Names of every built-in module and global object of this Node.js, for surface.py --self-check.
var where = require('module');
var list = (where.builtinModules || Object.keys(process.binding('natives'))).filter(function (n) {
  return !/^(_|internal|v8\/|node-inspect|deps)/.test(n) || /^_(http|stream|tls)/.test(n);
});
if (+process.versions.node.split('.')[0] >= 18) {
  list = list.concat(['node:test', 'node:sqlite', 'node:sea', 'node:test/reporters', 'node:quic', 'node:ffi', 'node:vfs']);
}
var out = { modules: {}, globals: {} };
var all = Function('return this')();
list.forEach(function (name) {
  try {
    out.modules[name.replace(/^node:/, '')] = Object.getOwnPropertyNames(require(name)).filter(function (k) {
      return !/^(_|length$|name$|prototype$|arguments$|caller$|default$|super_$)/.test(k) && /^[A-Za-z$]/.test(k);
    });
  } catch (e) { /* a module that needs a start option is not offered */ }
});
Object.getOwnPropertyNames(all).forEach(function (k) {
  if (!/^[A-Za-z]/.test(k)) return;
  var v, names = [];
  try { v = all[k]; } catch (e) { return; }
  if (v && (typeof v === 'function' || typeof v === 'object') && !/^(global|globalThis|process|require|module|navigator|localStorage|sessionStorage|crypto|performance)$/.test(k)) {
    names = Object.getOwnPropertyNames(v).concat(typeof v === 'function' && v.prototype ? Object.getOwnPropertyNames(v.prototype) : []).filter(function (x) {
      return /^[a-z]/i.test(x) && !/^(length|name|prototype|constructor|arguments|caller)$/.test(x);
    });
  }
  out.globals[k] = names;
});
console.log(JSON.stringify(out));
