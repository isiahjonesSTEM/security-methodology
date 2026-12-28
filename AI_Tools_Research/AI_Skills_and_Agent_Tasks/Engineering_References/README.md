# Engineering References

Skills that bring public knowledge to the people who can still use it: before something is ordered, designed or built.

| Skill | Asks |
|---|---|
| [`weakness-prevention`](./weakness-prevention) | Which kinds of weaknesses does this design invite, which rule prevents each one, who writes it, who tests it, and what do known records say about the parts we buy? Uses CWE, CAPEC, CVE, CPE, CVSS, KEV, EPSS and ICS advisories |
| [`controls-and-benchmarks`](./controls-and-benchmarks) | Is the control there, does it protect, who changed it, and did everybody check the change? Uses CCI, NIST SP 800-53, ISA/IEC 62443, STIGs and your own benchmarks |
| [`plc-logic-engineering`](./plc-logic-engineering) | What must never happen here, can it, and what does one failure take with it? Begins with functions and consequences. Uses the PLC Security Top 20 V1.0, PLCopen, MITRE ATT&CK for ICS and the safety standards |
| [`safety-systems-testing`](./safety-systems-testing) | Does each safety function reach the safe state every time, in time, and also when something is wrong? SIS, safety PLC, machines, burners, fire and gas, relays and safety without a program. Works together with `plc-logic-engineering` |
| [`api-application-testing`](./api-application-testing) | What must this API or application never let through, who may do what, and what can a call move? Follows each way from outside to control in DCS, SCADA, BMS, SIS, IoT, web and virtual machines. Uses the full OWASP lists, 974 checks |
| [`ai-model-testing`](./ai-model-testing) | What can the answer of this AI move, and what stops a wrong one? For assistants, copilots, optimizers, soft sensors, cameras and safety assistants inside PLC, SCADA, DCS and BMS products. Knows 35 features of 25 makers |
| [`ai-agent-testing`](./ai-agent-testing) | What may this agent do, who allowed it, and what stops it? For agents and tool servers that read, write, start or change something in PLC, SCADA, DCS, BMS, historians and engineering tools. A way to a protection is always a finding |
| [`iot-device-testing`](./iot-device-testing) | Is this still the device that people tested, who can change it, and what do its outputs do at a fault? For PLC, RTU, relays, meters, drives, HMI, switches, converters, firewalls, sensors and safety devices, with the properties of MITRE EMB3D |

The first one says what has to be true. The second one tests whether it is, and shares the checks of every change with the other skills. The third one tries to make happen what must never happen, in control logic, and follows every chain from AI, APIs, IoT devices and edge programs to the output that moves. The fourth one tests what an interface or application lets through on such a way, and passes firmware, radio and hardware checks to device testing. The fifth one tests the AI that makers now put into these products. The sixth one tests agents and their tools. The seventh one reviews the devices themselves, also the small switches, converters and firewalls in panels and racks.

All seven use the same 29 design rules and the same crosswalk, with IDs and official names.

These skills are not a news feed, a patch list or a score. The other areas are shown in [`INTERDEPENDENCIES.md`](../INTERDEPENDENCIES.md).
