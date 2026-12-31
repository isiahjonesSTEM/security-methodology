# Samples

Small files used to measure `scan.py`. **They contain deliberate defects. Never build them into a program, run or copy them.** The passwords and keys are invented.

| File | Contents |
|---|---|
| `nulls.kt`, `borders.kt` | Values that can be missing; the border to Java, C, Swift and the browser |
| `errors.kt`, `coroutines.kt`, `threads.kt` | Exceptions; coroutines, flows and channels; threads and locks |
| `numbers.kt`, `texts.kt`, `lists.kt` | Numbers and time; text and JSON; collections, equality and data classes |
| `old.kt`, `quality.kt` | Old functions, early coroutines and old parts of Android; quality |
| `android.kt`, `screens.kt`, `background.kt` | Open parts, web views, storage and permissions; screens and their life; work without a screen |
| `device.kt` | Storage and keys of the phone, Bluetooth, NFC, USB and serial |
| `server.kt`, `service.kt`, `client.kt`, `records.kt` | Web servers, files, commands, databases and logins; limits, addresses and times; the app beside a service; tokens, names of files and records |
| `network.kt` | Network, TLS, cryptography, secrets and logs |
| `assistant.kt` | An AI model, and tools that it can call |
| `plant.kt`, `control.kt` | Commands, values and protocols; control and functional safety |
| `modules.kt` | A module of a SCADA platform |
| `clean.kt`, `clean_android.kt`, `clean_plant.kt` | Correct code that looks similar and must not be reported. The first one compiles without a warning |
| [`panel`](./panel) | An Android project with mistakes in its manifest, build, resources and shared code |
| [`gateway`](./gateway) | A server with mistakes in its build, settings, container and service |
| [`plain_project`](./plain_project) | A project with nothing to report |
| [`compiled`](./compiled) | Finished apps and a library, stored as text |

Each defect line is labeled `EXPECT` with the check that must find it. The scan gets a copy without the labels. To add a check, add at least one defect and one correct look-alike. Build files end with `.sample`, so that no service takes their old libraries for ours. The tests use a copy with the real names.
