# Places

An operational test wants real conditions, and real conditions can hurt somebody. So each kind of event has places where it may run, and each place has proofs that come first.

| Kind of event | Means |
|---|---|
| `watch` | Look at normal work, and change nothing |
| `drill` | People play an event. Nothing is really broken |
| `change` | A setting, version or way of working is really changed |
| `load` | More load, messages or users than normal |
| `failure` | Something is really switched off, disconnected or gets a wrong input |
| `attack` | Security people try to get in or disturb. Never described here, and carried out by people who are named and allowed |
| `protection` | A protection really acts |

## What may run where

| Kind | Lab or test bench | Backup system at full capacity | Test zone in production | Maintenance window | Load phase | Running production |
|---|---|---|---|---|---|---|
| `watch` | yes | yes | yes | yes | yes | yes |
| `drill` | yes | yes | yes | yes | owner | owner |
| `change` | yes | owner | owner | owner | **no** | **no** |
| `load` | yes | owner | owner | owner | owner | **no** |
| `failure` | yes | owner | owner | owner | **no** | **no** |
| `attack` | yes | owner | owner | owner | **no** | **no** |
| `protection` | yes | owner and functional safety | owner and functional safety | owner and functional safety | **no** | **no** |

`owner` means that the owner allows this one event, with limits, a stop word and a way back. If a protection is in the place and the event is more than watching or a drill, the functional safety person allows it, too.

## The places

### Lab or test bench (`lab`)

- **Good for:** Failures, wrong input, attack, overload, new versions, training.
- **A result may claim:** How this configuration behaves. Never real reliability or real users alone.
- **Show first:** `same`, `accepted`.

### Backup system at full capacity (`backup`)

- **Good for:** Full load, long run, takeover and return, restore, updates.
- **A result may claim:** Nearly all, for this system. Strongest after it has carried the real mission.
- **Show first:** `same`, `full-load`, `cover`, `way-back`.

### Test zone in production (`test-zone`)

- **Good for:** Real devices, process, network and users, with failures and changes on purpose.
- **A result may claim:** Effective, suitable, survivable and safe for this zone. For others only if they are alike.
- **Show first:** `border`, `rest-goes-on`, `way-back`.

### Maintenance window (`window`)

- **Good for:** Failover, restore, power and network loss, tests of the complete chain, updates.
- **A result may claim:** Function and recovery times. Not normal workload.
- **Show first:** `safe-state`, `way-back`.

### Load phase (`load`)

- **Good for:** Normal, peak, agreed margin, long run, many users, devices or messages.
- **A result may claim:** Capacity, limits of use, and where it stops to keep up.
- **Show first:** `limits`, `informed`.

### Running production (`running`)

- **Good for:** Real users, seasons, events, failures and support over time.
- **A result may claim:** All four conclusions, for what was really seen.
- **Show first:** `permission`.

## Proofs

| Proof | What is shown | Holds for |
|---|---|---|
| `same` | Version, settings and parts compared with the plant, part by part. Differences are written down | 90 days |
| `accepted` | A person accepted this lab for this question | 365 days |
| `full-load` | It ran with real load or a load bank, for the real length | 90 days |
| `cover` | Somebody or something else covers the mission or protection, until when, and what happens if the main system fails now | 2 days |
| `way-back` | The way back was tried, with time and with the people who do it | 90 days |
| `border` | Commands, network, power, process and people cannot reach the rest. Tried, and not taken from a drawing | 2 days |
| `rest-goes-on` | The rest of the plant goes on without this zone | 30 days |
| `safe-state` | The process is in a safe state, and stays there | 2 days |
| `limits` | Limit and hold point for each step, and who stops it | 90 days |
| `informed` | Neighbors and shared services know when, and whom to call | 30 days |
| `permission` | A person allows to watch, with what, and which data | 365 days |

- `--way tried` or `--way seen` count. `--way paper` is recorded, does not count, and is a finding.
- A proof ends with its days, with `--until`, or with a change of the place or its systems.
- An attack outside of a lab always needs `border`, wherever it runs.

## Backup systems

A backup that runs at full capacity is the best place that most plants have. It shows real load, real people and real takeover. It also takes the reserve away. So the tool asks for `cover` before each event on it that is more than watching, and before each event that opens a redundancy (`opens`): who or what carries the mission now, until when, and what happens if the main system fails in this minute? If nobody covers, only the owner can decide it, for at most seven days, and for a protection only the functional safety person.

A backup is also never the same as the main system. Compare version, settings and parts, and write what differs.

## Maintenance windows

A window has a start, an end, and a last point to turn back. The way back was tried before, with its time. Nothing begins after the last point. If an event still runs then, that is a critical finding.
