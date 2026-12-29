# Programming Languages

One skill per language, for safety, quality and security testing. Each covers the full language, its standard library, and its dependencies, including code in other languages underneath it.

They prove defects and fixes on a private copy. The SQL skill also connects to approved real databases, such as test, spare and pre-production servers, and production in an approved maintenance window. Tests on real devices, applications and interfaces go to [`dynamic-testing`](../Verification_and_Validation/dynamic-testing), under an order that people sign.

| Skill | Covers |
|---|---|
| [`python-security-defect-testing`](./python-security-defect-testing) | Python 3, its standard library, installed packages and their native or Java parts |
| [`c-security-defect-testing`](./c-security-defect-testing) | C from K&R to C23, the standard and POSIX libraries, compilers and builds, firmware and drivers, and copied-in libraries |
| [`cpp-security-defect-testing`](./cpp-security-defect-testing) | C++ from C++98 and Visual C++ 6 to C++23 and the C++26 draft: objects, exceptions, templates, threads, safety and access, COM, Qt and other class libraries, controllers, firmware, drivers and robots, mixed builds and old compilers |
| [`java-security-defect-testing`](./java-security-defect-testing) | Java from 1.0 to 25: missing values, exceptions, threads, stored objects, web and logins, SCADA and building automation modules, gateways, protocols, safety, frameworks, Android apps in Java, builds, start commands, compiled archives and old versions |
| [`javascript-security-defect-testing`](./javascript-security-defect-testing) | JavaScript, TypeScript and Node.js from the first versions to ES2026, TypeScript 7 and Node.js 26: missing values, numbers, promises, events, prototype pollution, commands, files, web and logins, Node-RED, web HMI pages, gateways, protocols, safety, Electron, extensions, phone apps, cloud functions, tool servers of AI agents, small engines, packages, builds and old versions |
| [`sql-security-defect-testing`](./sql-security-defect-testing) | SQL of every database, old versions included: procedures, tables, rights, changes, jobs and settings, SQL inside programs, reports, HMI, ETL and AI tools, and approved tests on real databases that are not in running production |

The Python skill hands findings in native code to the C and C++ skills, and they hand the Python side of a boundary back. In a project with both, the C skill tests the `.c` files and the C++ skill tests the rest. The Java skill hands native code to the C and C++ skills and the Jython scripts of SCADA products to the Python skill, and takes the Java side of a boundary from all three. The JavaScript skill hands native modules to the C and C++ skills, and takes the pages, scripts and flows around the other languages. All of them hand statements, rights and tables to the SQL skill, and it hands the program around a statement back.
