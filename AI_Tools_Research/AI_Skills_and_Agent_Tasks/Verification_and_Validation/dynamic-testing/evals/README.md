# Evals

```
python3 evals/run_evals.py
```

Takes about three minutes. A simulated controller, I/O box and application run on this computer, and the tool really connects to them over the network. The evals try every built-in connection, also a serial port, a tool of the user and a tool server. They plant eleven faults, such as a refusal that writes anyway, a quick restart, a wrong screen, a crash without alarm, and an answer that gives orders to an AI, and each one has to be found. They try to cheat: an order without signature, paper instead of a try, an address of the plant, a public address, an AI that signs, closes or tests a protection, two testers at once, more load than allowed, a pass after a fail without a change, and closing without looking. They stop a run in the middle, take a fix through its retest until the point is closed, and exchange real files with the skills for ISA/IEC 62443, acceptance, controller logic, verification, corrective action and the POA&M. Nothing leaves this computer.
