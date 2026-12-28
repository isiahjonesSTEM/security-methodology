# Programming Languages

One skill per language. Each covers the full language, its standard library, and its dependencies, including code in other languages underneath it.

| Skill | Covers |
|---|---|
| [`python-security-defect-testing`](./python-security-defect-testing) | Python 3, its standard library, installed packages and their native or Java parts |
| [`c-security-defect-testing`](./c-security-defect-testing) | C from K&R to C23, the standard and POSIX libraries, compilers and builds, firmware and drivers, and copied-in libraries |
| [`cpp-security-defect-testing`](./cpp-security-defect-testing) | C++ from C++98 and Visual C++ 6 to C++23 and the C++26 draft: objects, exceptions, templates, threads, safety and access, COM, Qt and other class libraries, controllers, firmware, drivers and robots, mixed builds and old compilers |
| [`sql-security-defect-testing`](./sql-security-defect-testing) | SQL of every database, old versions included: procedures, tables, rights, changes, jobs and settings, SQL inside of programs, reports, HMI, ETL and AI tools, and tests on real databases that are not production |

The Python skill hands findings in native code to the C and C++ skills, and they hand the Python side of a boundary back. In a project with both, the C skill tests the `.c` files and the C++ skill tests the rest. All of them hand statements, rights and tables to the SQL skill, and it hands the program around a statement back.
