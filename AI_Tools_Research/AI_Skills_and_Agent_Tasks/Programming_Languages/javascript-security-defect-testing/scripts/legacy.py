#!/usr/bin/env python3
"""Old JavaScript in the source: functions of Node.js that are deprecated or gone, Internet Explorer, JScript, Windows Script
Host, browser functions that no longer exist, and language parts that should not be used any more."""
import re

from jslook import dotted, fixed, prop, strip, text, walk

NODE = {"fs.exists": "fs.access or fs.stat", "fs.rmdir": None, "url.parse": "new URL", "url.resolve": "new URL(path, base)", "querystring.escape": None, "crypto.DEFAULT_ENCODING": "name the encoding in each call", "crypto.createCredentials": "tls.createSecureContext (gone since Node.js 11)", "crypto.Credentials": "tls.SecureContext (gone)", "crypto.pseudoRandomBytes": "crypto.randomBytes", "crypto.rng": "crypto.randomBytes", "crypto.fips": "crypto.setFips",
        "tls.createSecurePair": "tls.TLSSocket (gone since Node.js 24)", "tls.parseCertString": "querystring.parse (gone)", "http.createClient": "http.request (gone since Node.js 9)", "process.binding": "a public function", "process.EventEmitter": "require('events') (gone)", "process.assert": "assert (gone since Node.js 23)", "process.umask": None, "util.print": "console.log (gone since Node.js 12)", "util.puts": "console.log (gone)", "util.debug": "console.error (gone)",
        "util.error": "console.error (gone)", "util.pump": "stream.pipeline (gone)", "util.exec": "child_process.exec (gone)", "util.isArray": "Array.isArray (gone since Node.js 23)", "util.isDate": "instanceof Date (gone since Node.js 23)", "util.isRegExp": "instanceof RegExp (gone since Node.js 23)", "util.isError": "Error.isError (gone since Node.js 23)", "util.isBuffer": "Buffer.isBuffer (gone since Node.js 23)", "util.isFunction": "typeof (gone since Node.js 23)", "util.isString": "typeof (gone since Node.js 23)", "util.isNumber": "typeof (gone since Node.js 23)",
        "util.isObject": "typeof (gone since Node.js 23)", "util.isUndefined": "=== undefined (gone since Node.js 23)", "util.isNull": "=== null (gone since Node.js 23)", "util._extend": "Object.assign", "util.log": "a logger (gone since Node.js 23)", "assert.fail": None, "domain.create": "async_hooks, AsyncLocalStorage", "domain.createDomain": "async_hooks, AsyncLocalStorage", "events.EventEmitter.listenerCount": "emitter.listenerCount", "os.getNetworkInterfaces": "os.networkInterfaces (gone)", "os.tmpDir": "os.tmpdir (gone since Node.js 14)",
        "repl.builtinModules": "module.builtinModules", "child_process.customFds": "stdio", "module.requireRepl": None, "timers.enroll": "setTimeout (gone)", "timers.unenroll": "clearTimeout (gone)", "timers.active": "refresh (gone)", "path._makeLong": "path.toNamespacedPath", "fs.lchmod": None, "fs.truncateSync": None, "vm.runInDebugContext": "the inspector module (gone since Node.js 10)", "http.OutgoingMessage.prototype._headers": "getHeaders (gone)", "SlowBuffer": "Buffer.allocUnsafeSlow (gone since Node.js 25)", "buffer.SlowBuffer": "Buffer.allocUnsafeSlow (gone since Node.js 25)", "GLOBAL": "globalThis (gone since Node.js 14)", "root": None}
MODULES = {"sys": "util (renamed)", "domain": "AsyncLocalStorage", "punycode": "the punycode package or new URL", "constants": "fs.constants, os.constants", "_linklist": "gone", "_debugger": "node inspect (gone)", "freelist": "gone", "smalloc": "Buffer (gone)", "tracing": None}
OLDHTML = {"anchor", "big", "blink", "bold", "fixed", "fontcolor", "fontsize", "italics", "link", "small", "strike", "sub", "sup"}
IE = {"ActiveXObject": "XMLHttpRequest, fetch, or a signed program", "XDomainRequest": "fetch with CORS", "attachEvent": "addEventListener", "detachEvent": "removeEventListener", "execScript": "nothing", "createStyleSheet": "a <style> element", "showModalDialog": "<dialog>", "createEventObject": "new Event", "fireEvent": "dispatchEvent"}
GONE = {"window.applicationCache": "a service worker", "applicationCache": "a service worker", "openDatabase": "IndexedDB", "window.openDatabase": "IndexedDB", "document.domain": "postMessage with an origin", "document.registerElement": "customElements.define", "navigator.plugins": None, "window.webkitStorageInfo": "navigator.storage", "document.execCommand": "the Clipboard and Selection functions", "Object.observe": "Proxy", "Array.observe": "Proxy", "document.captureEvents": "addEventListener", "window.captureEvents": "addEventListener", "navigator.getUserMedia": "navigator.mediaDevices.getUserMedia", "document.clear": "nothing"}
WSH = re.compile(r"^(WScript|WSH)\.|^(Server|Session|Application|Response|Request)\.(CreateObject|MapPath|Write|QueryString|Form|ServerVariables)$|^(importPackage|importClass|JavaImporter)$|^Packages\.java|^java\.(lang|io|util|net)\.")


def run(r, u, project):
    look = u.look

    def hit(rule, n, note="", names=(), once=None):
        r.hit(rule, getattr(n, "at", None) or n.line, n.fn, note, names, None, once=once)
    done = set()
    for n in walk(u.tree):
        k = n.k
        if k == "With":
            hit("JS-OLD-05", n, "with: write the object in front of each name")
        elif k in ("Call", "New"):
            cn = look.cname(n.f)
            short = cn.rsplit(".", 1)[-1]
            if NODE.get(cn):
                hit("JS-OLD-02", n, f"{cn}: {NODE[cn]}", [short])
            elif cn == "fs.rmdir" and "recursive" in u.text_of(n):
                hit("JS-OLD-02", n, "fs.rmdir with recursive: fs.rm (gone since Node.js 25)", [short])
            elif cn == "require" and n.args and text(n.args[0]) in MODULES and MODULES[text(n.args[0])]:
                hit("JS-OLD-02", n, f"{text(n.args[0])}: {MODULES[text(n.args[0])]}", [text(n.args[0])])
            if short in IE and (short in ("ActiveXObject", "XDomainRequest", "execScript", "showModalDialog") or n.f.k == "Mem"):
                hit("JS-OLD-03", n, f"{short}: {IE[short]}", [short])
            elif GONE.get(cn):
                hit("JS-OLD-06", n, f"{cn}: {GONE[cn]}", [short])
            elif WSH.search(cn) or cn == "ActiveXObject":
                hit("JS-OLD-08", n, cn, [short], once="wsh")
            if short == "open" and n.f.k == "Mem" and len(n.args) > 2 and fixed(n.args[2]) is False and (re.search(r"XMLHttpRequest\(\)", look.cname(n.f.obj)) or re.search(r"xhr|http|req", u.text_of(n.f.obj), re.I)):
                hit("JS-OLD-06", n, "synchronous XMLHttpRequest stops the page: fetch")
            elif re.search(r"\$\.ajax$|jQuery\.ajax$", cn) and n.args and fixed(prop(n.args[0], "async")) is False:
                hit("JS-OLD-06", n, "synchronous request stops the page: async")
            elif short in ("addEventListener", "on") and n.args and text(n.args[0]) == "unload":
                hit("JS-OLD-06", n, "unload: pagehide")
            elif short == "substr" and n.f.k == "Mem":
                hit("JS-OLD-05", n, "substr: slice", ["substr"], once="substr")
            elif short in OLDHTML and n.f.k == "Mem" and strip(n.f.obj).k in ("Str", "Tpl"):
                hit("JS-OLD-05", n, f"{short}: an element", [short])
            elif short in ("__defineGetter__", "__defineSetter__", "__lookupGetter__", "__lookupSetter__"):
                hit("JS-OLD-05", n, f"{short}: Object.defineProperty", [short])
            elif cn == "Date" and k == "New" and False:
                pass
        elif k == "Mem" and not n.computed:
            d = dotted(n) or ""
            cn = look.cname(n)
            if d in ("arguments.callee", "arguments.caller"):
                hit("JS-OLD-05", n, "arguments.callee: give the function a name")
            elif d == "document.all" or d.startswith("document.all.") and d not in done:
                hit("JS-OLD-03", n, "document.all: getElementById", ["all"], once="all")
            elif d == "window.event" and u.host in ("html", "asp"):
                hit("JS-OLD-03", n, "window.event: the parameter of the handler", ["event"], once="event")
            elif GONE.get(d) and not (n.up is not None and n.up.k == "Call" and n.up.f is n) and not (n.up is not None and n.up.k in ("If", "Log", "Un", "Cond")):
                hit("JS-OLD-06", n, f"{d}: {GONE[d]}", [n.prop], once=d)
            elif NODE.get(cn) and not (n.up is not None and n.up.k in ("Call", "New") and n.up.f is n) and cn in ("crypto.DEFAULT_ENCODING", "crypto.fips", "process.EventEmitter"):
                hit("JS-OLD-02", n, f"{cn}: {NODE[cn]}", [n.prop])
            elif n.prop == "__proto__" and n.up is not None and n.up.k == "Asg" and n.up.left is n:
                hit("JS-OLD-05", n, "__proto__: Object.create or Object.setPrototypeOf", ["__proto__"])
        elif k == "Import" and n.source in MODULES and MODULES[n.source]:
            hit("JS-OLD-02", n, f"{n.source}: {MODULES[n.source]}", [n.source])
        elif k == "Space" and u.kind == "ts" and not u.path.endswith(".d.ts") and not getattr(n, "declared", False) and n.body is not None and n.up is u.tree and n.name != "{" and re.match(r"\s*(module|namespace)\s+[A-Z]", u.text[n.start:n.start + 60]):
            hit("JS-OLD-09", n, "namespace: a module file", [str(n.name)], once="ns")
    if re.search(r"<!--\s*$|<!--.*\n", u.source[:200]) and u.host is None and re.match(r"\s*<!--", u.source):
        r.hit("JS-OLD-05", u.first, None, "HTML comment at the beginning of a script")
