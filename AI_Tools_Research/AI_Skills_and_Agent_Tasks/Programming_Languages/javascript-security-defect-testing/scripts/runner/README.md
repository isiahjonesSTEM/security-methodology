# Runner

Files that `prove.py` and `surface.py` run with the Node.js you choose. They use old syntax, so that they work from Node.js 0.12 on.

| File | Does |
|---|---|
| `step.js` | Runs one step of a proof and says how it ended: result, error, rejected promise nobody looked at, exit, no answer in time. Stops every connection that would leave this machine, and offers the helpers `t` |
| `importer.js` | Loads ES modules and TypeScript, and puts stand-ins in place of packages that are missing |
| `page.js` | A very small page for scripts of a browser. It is not a browser |
| `alone.py` | On Linux, starts Node.js without any network but its own, as a second lock |
| `names.js` | Lists every module, object and name of this Node.js, for `surface.py --self-check` |
