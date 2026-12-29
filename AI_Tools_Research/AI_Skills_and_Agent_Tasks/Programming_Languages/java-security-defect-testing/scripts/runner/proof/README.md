# Helpers for proofs

`Check.java` is compiled with every proof, which uses it with `import proof.Check;`.

| Call | Does |
|---|---|
| `Check.get(object, "field")`, `Check.set(object, "field", value)` | Reads or writes a private field. Give the class for a static one |
| `Check.call(object, "method", values...)` | Calls a private method, or a constructor with the name `new` |
| `Check.race(rounds, job, job)` | Runs the jobs at the same moment, again and again. Gives back the first failure |
| `Check.openFiles()`, `Check.heldMemory()`, `Check.millis(job)` | Open files and connections, memory still held, and time |
| `Check.server(answer, silent)` | A server on this machine that gives one answer to each connection, or accepts and never answers. Gives back the port |
| `Check.read(stream, limit)` | Everything a stream gives, up to a limit |
