# File formats

CSV with these columns, or JSON with the same names. Dates are `2026-12-31`. What nobody knows stays empty, and becomes a question.

## Functions

`functions-template.csv`, one row for each safety function.

| Column | Needed | Contents |
|---|---|---|
| `id` | Yes | Such as `SF-1`. `UNIT` is taken: it stands for the whole system |
| `what` | Yes | What it does, in one sentence |
| `area` | Yes | One of `safety.py areas` |
| `hazard` | Yes | What happens without it |
| `consequence` | Yes | `injury`, `environment`, `equipment`, `product`, `downtime`, `data`, `small`. The worst that can really happen |
| `safe_state` | Yes | The safe state of each output, in words |
| `built_by` | Yes | Person, company or AI that built the logic. It cannot test it |
| `owner`, `where` |  | Who is responsible, and where it is |
| `requirement` |  | Number and revision of the requirement. Empty is always a finding |
| `requirement_by` |  | Who wrote it |
| `target` |  | `SIL 2`, `PL d` |
| `mode` |  | `low`: asked less than once a year. `high`: more often, or all the time |
| `demand` |  | The condition of each channel, separated by `;`: `PT1 >= 90; PT2 >= 90` |
| `bad` |  | The fault signal of each channel, in the same order |
| `bad_counts` |  | What a faulty channel counts as: `trip` or `alarm` |
| `vote` |  | `1oo1`, `1oo2`, `2oo3`. Needed for more than one channel |
| `outputs` |  | What has to be true in the safe state, separated by `;`: `NOT Feed_Valve; NOT Pump` |
| `trip`, `reset` |  | The latch, and the reset signal |
| `bypass` |  | The bypass signals, separated by `;` |
| `bypass_alarm`, `bypass_max_s` |  | The signal that shows the bypass, and how long it may last |
| `logic_s` |  | Seconds of filter, scan and network |
| `response_max_s`, `process_safety_s` |  | Allowed time from demand to safe state, and the time until the hazard |
| `proof_test_months`, `last_test`, `test_scope` |  | Interval, date, and `whole`, `partial` or `logic` |
| `parts` |  | IDs of the parts, separated by `;` |

## Parts

`parts-template.csv`.

| Column | Needed | Contents |
|---|---|---|
| `id`, `what` | Yes |  |
| `kind` | Yes | One of `sensor`, `logic`, `output`, `element`, `network`, `supply` |
| `place`, `maker`, `product`, `note` |  |  |
| `order_no`, `approved_order`, `firmware`, `approved_firmware` |  | What is installed, and what the requirement or certificate names |
| `safety_rated` |  | `yes` or `no`. Empty becomes a question |
| `needs` |  | What it depends on: tap, supply, cabinet, network. Used to find what channels share |
| `also_control` |  | `yes` if the control system uses it, too |
| `time_s` |  | Slowest time in seconds |
| `vote` |  | Vote of its stage |
| `lambda_du` |  | Dangerous undetected failures for each hour, such as `2e-7` |
| `beta`, `coverage` |  | From 0 to 1: common cause, and what the proof test finds |
| `repair_h`, `installed`, `life_years` |  | Repair time, date, useful life |
| `support_until` |  | Date, from the maker |
| `settings_locked` |  | `yes` if it cannot be changed with a tool or over the network |

## Limits

`limits-template.csv`, one row for each set value.

| Column | Needed | Contents |
|---|---|---|
| `id`, `function`, `what` | Yes |  |
| `approved`, `running` | Yes | Value on the approved sheet, and the one that a person read in the controller |
| `direction` | Yes | `high`: trips above. `low`: trips below |
| `unit`, `reason` |  | Unit, and where the value comes from |
| `pre_alarm`, `process_limit` |  | The alarm before it, and the limit of the plant |

## State

`state-template.csv`: `name`, `value`, `about`, `since`, `until`, `by`, `note`. A person reads it from the running controller, its display or the cabinet. The newest file counts as a whole, so a force that is not in it any more is gone.

| Name | Contents |
|---|---|
| `signature_validated` | Signature in the validation report |
| `signature_running` | Signature that the running controller shows |
| `signature_offline` | Signature of the project that is kept |
| `locked` | Yes or no: the safety program is locked |
| `key` | Position of the key switch, such as run, program or remote |
| `changes_from_network` | Yes or no: it takes changes from the network with nobody at the device |
| `border_managed_from` | Zone from which the border device can be managed, or none |
| `writer` | About: who writes. value: what it writes |
| `force` | About: the tag. value: its forced value |
| `bypass` | About: what is bypassed. value: active or off |
| `simulated` | About: the sensor. value: yes or no |
| `standard_signal` | About: the tag. value: release, trip only, or information |
| `remote_access` | About: who. value: open or closed |

A force or an active bypass needs `by`, `since` and `until`.

## Cause and effect chart

`chart-template.csv`. The first column is `cause`: a condition in the names of the logic. Each other column is an effect, in the form `NOT Feed_Valve`. `X` means that the cause has to lead to it.

## Conditions

`AND`, `OR`, `NOT`, comparisons and arithmetic, as in the [PLC skill](../../plc-logic-engineering/references/formats.md). Tag names must be those of the export.

## Place of a test

`--where` begins with `development`, `test`, `staging` or `production`, then a colon and the place: `test: lab bench 2`, `staging: skid before start-up`, `production: maintenance window May 3`. Production without a window or outage is refused. Production, and every test by an AI, needs `--order`.

## Results of dynamic testing

`collect --dynamic` takes `results-for-safety-systems-testing.csv`: `id`, `result`, `seen`, `by`, `on`, `where`, `version`, `evidence`, `order`. A result without an order, or from the one who built the function, is not taken.
