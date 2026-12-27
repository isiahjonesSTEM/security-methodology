# Engineering References

Skills that bring public knowledge to the people who can still use it: before something is ordered, designed or built.

| Skill | Asks |
|---|---|
| [`weakness-prevention`](./weakness-prevention) | Which kinds of weaknesses does this design invite, which rule prevents each one, who writes it, who tests it, and what do known records say about the parts we buy? Uses CWE, CAPEC, CVE, CPE, CVSS, KEV, EPSS and ICS advisories |
| [`controls-and-benchmarks`](./controls-and-benchmarks) | Is the control there, does it protect, who changed it, and did everybody check the change? Uses CCI, NIST SP 800-53, ISA/IEC 62443, STIGs and your own benchmarks |
| [`plc-logic-engineering`](./plc-logic-engineering) | What must never happen here, can it, and what does one failure take with it? Begins with functions and consequences. Uses the PLC Security Top 20 V1.0, PLCopen, MITRE ATT&CK for ICS and the safety standards |

The first one says what has to be true. The second one tests whether it is, and shares the checks of every change with the other skills. The third one tries to make happen what must never happen, in control logic, and follows every chain from AI, APIs, IoT devices and edge programs to the output that moves. Four more are planned beside it, on the same list: APIs and applications, AI models, AI agents, and IoT devices.

All three use the same 29 design rules and the same crosswalk, with IDs and official names.

These skills are not a news feed, a patch list or a score. The other areas are shown in [`INTERDEPENDENCIES.md`](../INTERDEPENDENCIES.md).
