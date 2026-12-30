# Samples

Small files used to measure `scan.py`. **They contain deliberate defects. Never build them into a program, run or copy them.** The passwords and keys are invented.

| File | Contents |
|---|---|
| `errors.go`, `habits.go` | Lost errors and panics; mistakes that are easy to overlook when a person reads the code |
| `values.go`, `texts.go`, `types.go` | Nil and numbers; text, time, slices and maps; methods, defer, JSON and other stored data |
| `parallel.go`, `resources.go` | Goroutines, channels, locks and context; files, connections, unsafe code and assembly |
| `native.go` | Go that calls C |
| `files.go`, `data.go` | Paths, archives and commands; SQL and other text that becomes an instruction |
| `web.go`, `network.go` | Web servers, logins and rights; network, TLS, cryptography, secrets and logs |
| `plant.go`, `control.go` | SCADA and protocols; control and functional safety |
| `device.go` | TinyGo and small devices |
| `quality.go` | Quality, old functions and settings |
| `clean.go`, `clean_plant.go` | Correct code that looks similar and must not be reported |
| [`old_project`](./old_project) | Old modules, settings, a Makefile, a container and a service |
| [`gopath_project`](./gopath_project) | A project from the time before modules |
| [`plain_project`](./plain_project) | A project with nothing to report |

Each defect line is labeled `EXPECT` with the check that must find it. The scan gets a copy without the labels. To add a check, add at least one defect and one correct look-alike. Compiled programs are made during the tests, so none are kept here. Build files end with `.sample`, so that no service takes their old modules for ours. The tests use a copy with the real names.
