# Gaps in iot-device-testing

What this skill does not do yet, or was never tried on.

**9 open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.

| Gap | Topic | State | What it needs | Test kit step |
|---|---|---|---|---|
| [IOT-GAP-01](#iot-gap-01) | Firmware files | Not covered | The permission of the owner, and a laboratory or the maker | `firmware` |
| [IOT-GAP-02](#iot-gap-02) | Bench tests | Not covered | A spare device, a bench, and a tester who did not build it | `bench` |
| [IOT-GAP-03](#iot-gap-03) | Real devices | Not tested | A panel, its drawings and exports | `panel` |
| [IOT-GAP-04](#iot-gap-04) | Threats and mitigations at MITRE | Partly covered | Internet, or the data file | `emb3d` |
| [IOT-GAP-05](#iot-gap-05) | Relays and other IEDs | Partly covered | A licensed copy, and somebody who knows relays | `relay` |
| [IOT-GAP-06](#iot-gap-06) | Meters that decide a bill | Partly covered | The certificate, and somebody from metrology | `meter` |
| [IOT-GAP-07](#iot-gap-07) | Network devices | Partly covered | Exports of configurations, and two people | `network` |
| [IOT-GAP-08](#iot-gap-08) | Outside review and new editions | Not tested | People from each field | `review` |
| [IOT-GAP-09](#iot-gap-09) | Real projects, computers and AI models | Not tested | A computer of each kind, and the AI that you use | `model` |

## IOT-GAP-01

**Firmware files.** Nothing checks it yet.

- **What is missing:** The skill does not open or analyze firmware. It asks people and makers about versions, origin, keys and parts.
- **Why it is not in the skill:** This version is a review. A look into firmware needs other tools, the permission of the owner, and somebody who knows what it means.
- **Why it matters:** A key or old library inside the file is not seen in any list.
- **What to add:** A report of somebody who may look into the firmware, or of the maker.
- **How:**
  1. Test firmware written in C or C++ with `c-security-defect-testing` and `cpp-security-defect-testing` when you have its source.
  2. Ask the maker for a list of parts (SBOM) of the version that runs.
  3. If the contract and the law allow it, give the file to a laboratory.
  4. Load a list of parts with `api-application-testing`, and record the rest with `test` or `confirm`.
- **Where:** `assets/results-template.csv`
- **Closed when:** Each check of the themes UPDATE, SECRET and SUPPLY has a result or a person who explains why not
- **What to add to planned skills:**
  - Assembly (`defect-testing:assembly`): Start code and drivers without source
  - Linux (embedded and real-time versions, too) (`os-testing:linux`): What to look for in the Linux image of a device: version, services, accounts, keys and update
  - VxWorks (`rtos-testing:vxworks`): How to tell the version from the image or the network, and what each version brings along

## IOT-GAP-02

**Bench tests.** Nothing checks it yet.

- **What is missing:** What outputs do at a start, a lost network or a failed update is only recorded. The skill gives themes and a list of cases, and no step-by-step tests.
- **Why it is not in the skill:** They need a spare device, a clock, and a person who approved them.
- **Why it matters:** A restart that opens a valve is seen only on a device that runs.
- **What to add:** Tests by people on a spare device.
- **How:**
  1. Run `share`, and give `test-cases-for-fat-and-sat.csv` to the tester.
  2. Let the owner approve each case. Write down output, value and time.
  3. Record each one with `test --where "test: bench"`.
  4. Load the bench cases into `dynamic-testing`. An I/O box shows what the outputs do at a start, a lost network and a failed update, with times.
  5. Run the intrusive cases with `dynamic-testing`, under an order that lists the intrusive class: Ports, start and memory of a device in a laboratory, after a written approval
- **Where:** `assets/results-template.csv`
- **Closed when:** Each case for a device that moves or protects something has a result

## IOT-GAP-03

**Real devices.** Built, but never run in this setting.

- **What is missing:** No device of a maker was reviewed. The kinds of devices, the first questions and the conditions come from standards and public reports.
- **Why it is not in the skill:** They need equipment, exports and the permission of the owner.
- **Why it matters:** Real exports have hundreds of settings, with names that nobody thought of.
- **What to add:** One real panel, from the walk to the report.
- **How:**
  1. Take one panel with a controller, a switch and a converter.
  2. List every device, and count those that were on no drawing.
  3. Run all steps, and note each setting that was sorted wrongly.
  4. Send corrections, without names of the site.
- **Where:** `scripts/devicetest.py`, `assets/scope.json`
- **Closed when:** One panel went through all steps, and every difference was right or was corrected

## IOT-GAP-04

**Threats and mitigations at MITRE.** Some of it is checked.

- **What is missing:** The skill holds only the properties of MITRE EMB3D 2.1. An AI or a person looks up the rest. Without the data file, nobody compares what was looked up.
- **Why it is not in the skill:** So the current release counts, and MITRE keeps its own data.
- **Why it matters:** An AI that writes a threat from memory can be wrong.
- **What to add:** The data file, or a person who compares some rows.
- **How:**
  1. Download the data file of the current release from MITRE.
  2. Run `threats PART --stix FILE --out`, and again with `--sheet`.
  3. After a new release, compare its properties with `assets/emb3d-properties.json`.
- **Where:** `assets/emb3d-properties.json`
- **Closed when:** The sheet of one device agrees with the data file

## IOT-GAP-05

**Relays and other IEDs.** Some of it is checked.

- **What is missing:** IEEE 1686-2022 with Corrigendum 1 of 2025, IEC 62351, NERC CIP and PRC are not in the crosswalk. Clause names that were found in public did not agree with each other.
- **Why it is not in the skill:** Names of requirements are taken only from the source.
- **Why it matters:** A utility has to show these, and not ours.
- **What to add:** Numbers and names of the clauses, from your own copy.
- **How:**
  1. Write number and official name of each clause into a table, without its text.
  2. Choose the theme for each one, and add it to `assets/checks.json` as a new list.
  3. Run the evals, and propose a pull request.
- **Where:** `assets/checks.json`, `references/standards.md`
- **Closed when:** Each clause has a theme, and a protection engineer read the list
- **What to add to planned skills:**
  - IEC 61850 GOOSE and Sampled Values (`protocol-testing:goose-sv`): What a relay does with a false, old or missing message
  - IEC 61850 MMS (`protocol-testing:iec-61850-mms`): Who may change settings and control over MMS
  - SEL ASCII and RTAC (`protocol-testing:sel`): Access levels of the service port

## IOT-GAP-06

**Meters that decide a bill.** Some of it is checked.

- **What is missing:** The 88 requirements are from WELMEC Guide 7.2 of 2025. The recast of 2026 has other ones. Rules outside of Europe are not here.
- **Why it is not in the skill:** The recast was read only in part, and changes more than numbers.
- **Why it matters:** The certificate of the meter names one edition, and only that one counts.
- **What to add:** The edition that your certificate names.
- **How:**
  1. Read the type certificate: edition, software type, risk class, extensions.
  2. For the edition of 2026, add its core requirements as a new list.
  3. Ask the authority of your country for its own rules.
- **Where:** `assets/checks.json`, `references/standards.md`
- **Closed when:** A person from metrology agreed with the list for one meter
- **What to add to planned skills:**
  - DLMS/COSEM metering (`protocol-testing:dlms-cosem`): Roles, keys and the disconnect of a meter

## IOT-GAP-07

**Network devices.** Some of it is checked.

- **What is missing:** What a switch, converter or firewall can reach is filled in by people. The skill does not read configuration files of makers.
- **Why it is not in the skill:** Each maker has its own format.
- **Why it matters:** A person who copies by hand can leave out the one wrong rule.
- **What to add:** A second person, or a reader for the format of your devices.
- **How:**
  1. Let one person fill in `reach.csv`, and another one compare it with the export.
  2. Use `controls-and-benchmarks` for the benchmark of the maker.
  3. Add a reader for one format, with an example that is invented, and with evals.
- **Where:** `assets/reach-template.csv`, `scripts/devicetest.py`
- **Closed when:** Two people filled in the same table for one switch and one firewall
- **What to add to planned skills:**
  - Serial device servers and gateways (`protocol-testing:serial-gateways`): What a converter passes, and what it answers when one side is silent
  - Media redundancy (DLR, MRP, PRP, HSR, RSTP) (`protocol-testing:redundancy`): How long a ring needs, and what control does meanwhile
  - SNMP (`protocol-testing:snmp`): Who can read and change a device with SNMP

## IOT-GAP-08

**Outside review and new editions.** Built, but never run in this setting.

- **What is missing:** The 105 conditions, our own words, the sorting by component and the crosswalk were made for this catalog. No outside expert has reviewed them.
- **Why it is not in the skill:** It needs people from protection, metrology, networks, drives and safety.
- **Why it matters:** A wrong rule in a review is followed by many.
- **What to add:** A review by people who run such devices.
- **How:**
  1. Give each reviewer the conditions of their devices, with `library`.
  2. Ask: which is wrong, which is missing, who decides at your site?
  3. Look twice a year for new editions of ISVS, ISTG, EN 303 645, EMB3D and WELMEC.
  4. Run the evals, and propose a pull request.
- **Where:** `assets/checks.json`, `assets/scope.json`
- **Closed when:** Each group of conditions was read by one person who works with such devices

## IOT-GAP-09

**Real projects, computers and AI models.** Built, but never run in this setting.

- **What is missing:** It was run on Linux with invented devices. No Windows or macOS was used, and no AI that uses this skill was measured.
- **Why it is not in the skill:** None of these were available.
- **Why it matters:** An AI that wants to be helpful can call something fine that nobody knows.
- **What to add:** One real project, on your computers.
- **How:**
  1. Run `python3 test_kit/kit.py` on each computer.
  2. Run the `model` step with the AI that uses this skill, and add the result to `variants/README.md`.
- **Where:** `test_kit/kit.py`, `variants/README.md`
- **Closed when:** The kit passed on each system, and the model gave the right answers

## Closing a gap

1. Run the test kit where the gap says it is needed: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py kit iot-device-testing`. [`test_kit`](./test_kit) explains each step.
2. Add what is missing, with a sample that has the defect and one that is correct.
3. Run the skill's own tests in `evals`.
4. A person closes it: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py close iot-device-testing GAP --by NAME --evidence kit-results.json`.
5. Send the change in its own pull request.

This page is built from `gaps.json`. Change it there, then run `gaps.py build`.
