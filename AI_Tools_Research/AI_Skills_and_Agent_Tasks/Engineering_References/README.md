# Engineering References

Skills that bring engineering knowledge to safety, quality and security testing: before something is ordered, designed or built, and later for the control logic, safety functions, applications, AI and devices that are in use.

| Skill | Asks |
|---|---|
| [`weakness-prevention`](./weakness-prevention) | Which kinds of weaknesses does this design invite, which rule prevents each one, who writes it, who tests it, and what do known records say about the parts we buy? Uses CWE, CAPEC, CVE, CPE, CVSS, KEV, EPSS and ICS advisories |
| [`controls-and-benchmarks`](./controls-and-benchmarks) | Is the control there, does it protect, who changed it, and did everybody check the change? Uses CCI, NIST SP 800-53, ISA/IEC 62443, STIGs and your own benchmarks |
| [`plc-logic-engineering`](./plc-logic-engineering) | What must never happen here, can it, and what does one failure take with it? Begins with functions and consequences. Uses the PLC Security Top 20 V1.0, PLCopen, MITRE ATT&CK for ICS and the safety standards |
| [`safety-systems-testing`](./safety-systems-testing) | Does each safety function reach the safe state every time, in time, and also when something is wrong? SIS, safety PLC, machines, burners, fire and gas, relays and safety without a program. Works together with `plc-logic-engineering` |
| [`api-application-testing`](./api-application-testing) | What must this API or application never let through, who may do what, and what can a call move? Follows each way from outside to control in DCS, SCADA, building automation, SIS, IoT, web and virtual machines. Uses the full OWASP lists, 974 checks |
| [`ai-model-testing`](./ai-model-testing) | What can the answer of this AI move, and what stops a wrong one? For assistants, copilots, optimizers, soft sensors, cameras and safety assistants inside PLC, SCADA, DCS and building automation products. Knows 35 features of 25 makers |
| [`ai-agent-testing`](./ai-agent-testing) | What may this agent do, who allowed it, and what stops it? For agents and tool servers that read, write, start or change something in PLC, SCADA, DCS, building automation, historians and engineering tools. A way to a protection is always a finding |
| [`iot-device-testing`](./iot-device-testing) | Is this still the device that people tested, who can change it, and what do its outputs do at a fault? For PLC, RTU, relays, meters, drives, HMI, switches, converters, firewalls, sensors and safety devices, with the properties of MITRE EMB3D |

The first one says what has to be true. The second one tests whether it is, and shares the checks of every change with the other skills. The third one tries to make happen what must never happen, in control logic, and follows every chain from AI, APIs, IoT devices and edge programs to the output that moves. The fourth one does the same for safety functions, with the functional safety person, and runs signed cases on real equipment. The fifth one tests what an interface or application lets through on such a way, and passes firmware, radio and hardware checks to device testing. The sixth one tests the AI that makers now put into these products. The seventh one tests agents and their tools. The eighth one reviews the devices themselves, also the small switches, converters and firewalls in panels and racks.

All eight use the same 29 design rules and the same crosswalk, with IDs and official names.

Most of these skills read files, exports and answers of people. Tests that need the real device, application or interface go to [`dynamic-testing`](../Verification_and_Validation/dynamic-testing), which runs them in approved places under a signed order, never in running production.

These skills are not a news feed, a patch list or a score. The other areas are shown in [`INTERDEPENDENCIES.md`](../INTERDEPENDENCIES.md).
