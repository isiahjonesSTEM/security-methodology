# Samples

Small files used to measure `scan.py`. **They contain deliberate defects. Never build, run or copy them.** The passwords and keys are invented.

| File | Contents |
|---|---|
| `Values.java`, `Texts.java`, `Lists.java`, `Objects.java` | Null, numbers and time; text; collections, arrays and streams; equality, classes and exceptions |
| `Threads.java`, `Resources.java` | Threads and locks; files, archives, commands, connections and memory |
| `Loading.java`, `Data.java` | Reflection, native code, stored objects, RMI, JMX, JNDI and expressions; XML, JSON, YAML, SQL and mappers |
| `Web.java`, `Crypto.java` | Requests, sessions, rights and frameworks; cryptography, TLS, secrets and network |
| `Plant.java`, `Scada.java`, `Gateway.java` | Protocols and control; SCADA and building automation modules; OSGi, serial, Java ME, Java Card and real-time Java |
| `App.java`, `Screens.java` | Android; Swing, JavaFX and quality |
| `OldParts.java` | Old functions and classes |
| `Clean.java`, `CleanPlant.java` | Correct code that looks similar and must not be reported. The first one compiles without warnings on Java 17 and later |
| [`old_project`](./old_project) | Old builds, settings, start commands, a container, manifests and an app manifest |
| [`plain_project`](./plain_project) | A build with nothing to report |

Each defect line is labeled `EXPECT` with the check that must find it, or `EXPECT-NEXT` on the line before. To add a check, add at least one defect and one correct look-alike. Compiled classes and archives are made during the tests, so none are kept here. Build files end with `.sample`, so that no service takes their old libraries for ours. The tests use a copy with the real names.
