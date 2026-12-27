# Method

## Six questions for each device

1. Is it the device, version and setting that people tested?
2. Who can change firmware, settings, programs and outputs, from where, and who would notice?
3. What do its outputs do at a start, a restart, an update, a lost network and a fault?
4. What can it reach, and what does it need to reach?
5. Is its value true: unit, scale, time, quality?
6. Can the people at the site bring it back, without the maker?

## By kind

**PLC, RTU, edge controller.** The key switch or run mode counts only if it stops a change. Communication cards have their own firmware and logins. Apps beside control get a fixed share of time and memory.

**Protective relay and other IED.** Compare the settings in the relay with the file that the protection engineer released, one by one: pickup, time, group, ratios, phase order, logic, blocked functions. Ask for the last test up to the breaker, not only up to the relay. Put main and backup beside each other, and mark everything that is the same. Reading is work for the responsible person. A relay in use protects something.

**Meter.** First ask what it can cut, who releases that, and which supplies must never be cut. Then totals, ratios and the event log. If it decides a bill, the legal rules come on top, and a broken seal is work for the meter operator. If it also controls or sheds load, it needs the checks of a controller.

**Drive, motor protection, power supply, UPS.** What starts by itself after a dip or reset? Which limit protects the machine, and who can change it? A stop command over the network is no safe stop.

**HMI.** Does it show quality, unit and age of a value? What does it do when the controller is gone?

**Switch.** Switches in panels are often on no list. Which zones meet in it, and is a VLAN the only border? What happens to control when it stops, and do both halves of a ring hang on one supply? What does it do after a reset?

**Protocol and conduit converter.** Serial servers, gateways, media converters, modems. Everything behind it has the protection that the converter has. Does it pass only what is needed? What does it answer when one side is silent? Does it have a second way in?

**Firewall, router, remote access, one-way gateway.** Each rule has an owner, a reason and an end date. A rule for a port does not know whether somebody reads or writes. Ask what it does under load, at a fault and at a restart, and who chose that. A one-way gateway has its management somewhere.

**Sensor, positioner, remote I/O.** A changed range in the transmitter needs the same change in the controller. The safe position comes from the design, not from the setting.

**Safety device.** Other logins, tools and networks than normal devices. Firmware and settings as in the certificate. A bypass shows itself.

**Building, camera, wireless, tag.** What do doors, smoke control and pressure do at a fault? Who joins the radio network? Where does the camera network end?

## Where it is mounted

| Place | Ask |
|---|---|
| DIN rail in a cabinet | Key, free ports, the same supply as the controller |
| Local rack | Who shares it, and who may restart it |
| Field panel, pole, outdoor enclosure | Would somebody notice an open door? Heat, water, lightning |
| Inside a machine or skid | Own remote access of the supplier |

## MITRE EMB3D

The skill holds only the properties. They say what a device is made of, so they belong to the device and change with its version. Threats and mitigations change with each release of EMB3D, so they are looked up at MITRE when they are needed, and stored in your record with release and date.

- A property that nobody knows counts as if it were there.
- MITRE links properties to threats, and threats to mitigations. The sorting by component is ours.
- A mitigation is there when a person or a document of the maker says so. That is not a test.
- A threat without a known mitigation is a question. Zones, locks and people outside of the device can answer it, too. Write that in `how_known`.

## Who decides

| Always a finding | Who can decide otherwise |
|---|---|
| A relay can be changed over the network | The responsible protection engineer |
| A safety device, or a device in a safety system, can be changed over the network | The functional safety person |
| Remote disconnect without a second person or without a list | The person responsible for the supply |
| A zone border is managed from the less protected side | The owner of the more protected zone |

A decision is in writing, has evidence and an end date of 13 months at most, and stays in the report. It ends when the version or something about the finding changes. Who built or set up the device does not decide.

## What each result is worth

| Result | Worth |
|---|---|
| No difference in the settings | The two exports are the same. Nobody knows yet whether the released ones are right |
| No question | Nothing. It was not in this table |
| Answer of the maker | A claim, with a name and date |
| Test of a person on a bench | This device, this version, this day |
| `happens` | It is so, and goes on the list |

## Where people may try something

| Where | What |
|---|---|
| Exports, drawings, manuals | Anybody, also an AI |
| Spare device on a bench, factory, laboratory | People, after a named person approved it, who is not the tester |
| Stop of the plant | The responsible person, with isolation as the site rules say |
| Relay, safety device, or anything else in use | Reading only, by its responsible person |

Meters, relays and drives are near dangerous voltage and stored energy. The isolation rules of the site come first.

## Not in this version

Analysis of firmware files, and step-by-step bench tests. Until somebody closes these gaps, people with a laboratory do the work, and their results are recorded with `test`. Say in each report that this is open.
