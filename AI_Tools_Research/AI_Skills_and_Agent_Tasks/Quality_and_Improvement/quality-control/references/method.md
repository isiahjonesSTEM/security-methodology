# Method

## Why these steps

| Step | Why | What happens without it |
|---|---|---|
| Hold until released | Silence must not mean yes | Things go live because nobody objected |
| Locked checklists and limits | The rules are set before the result is known | The limit moves to where the result is |
| Unforeseeable sample | Nobody can prepare the right units | The first ten are always perfect |
| Second inspector | One look misses things | A wrong pass stays unnoticed |
| Debts with dates | Skipped checks are forgotten after the launch | The same gap is used in the next event |
| Prevention and detection for each event | Repair alone changes nothing | The event comes back somewhere else |
| Maintenance holds releases | Overdue maintenance is an open risk that nobody sees | It fails on the worst day |
| Planted mistakes | You learn how much an inspector misses | "100% passed" can mean that nobody looked |
| Charts before conclusions | Chance looks like a trend | People chase noise, and miss the real change |

## How hurry leads to the next event

1. A date or an event presses. Checks are left out, and access is opened to be faster.
2. It works, so nobody returns to it. The gap stays open.
3. The next failure or attack uses it. The repair is urgent again, and leaves out more.

The tool breaks this at three places. What was left out gets an owner and a date. The date has a consequence. And each event has to change the maintenance plan or a checklist.

## Samples

The tool looks for the smallest sample `n` and the largest allowed number of defective units `c` that keep both risks, calculated exactly for the size of the lot (hypergeometric distribution):

- a lot with `bad` percent defective units is accepted in at most `accept_bad` percent of cases;
- a lot with `good` percent is rejected in at most `reject_good` percent of cases.

If no smaller sample does that, every unit is inspected. Critical defects are never allowed, in any number. Safety lots and corrected lots are inspected completely. If one of the last five lots of the same kind and source was rejected, `bad` is halved. Minor defects have a limit of their own. Every defect that is found is corrected, also in an accepted lot.

## Control charts

For each kind of lot, the share of units with critical or major defects at the first inspection (p chart), with limits at three standard deviations around the average of the first 20 lots. Signals: a point above its limit, nine in a row on one side of the average, six in a row rising. Look for the cause of a signal, also of a good one. Without a signal, only a change of the process itself makes it better.

## Forecasts

A straight line by least squares through up to twelve measurements, from five on. It says when the limit is reached if things go on as before. If the values do not follow a line, use shorter intervals, or a better method outside this tool.

## Planted mistakes

- A person makes them, in a copy, before the inspection. They should look like real ones, of the kinds that matter.
- Nobody plants a mistake in something that is in use, or one that could do harm if it stayed.
- The range in the report shows how much the result can be trusted. With fewer than 20, say nothing.
- Measure again after each new version of a model.
- People are told beforehand, and are shown only as a group. Follow the law and the agreements on your site.

## Maintenance through the life cycle

| Phase | Assets | People | Data | Operations |
|---|---|---|---|---|
| Design | Access, spares and support time for each part | Roles and training needs | Owner, quality and keeping time | Procedures that will be needed |
| Build | Updates and seals in storage | Permits of builders | Settings under control | Tests of procedures |
| Install | First dates for each task | Training before the start | First backup, restored once | Every task has an owner |
| Operate | Versions, wear, calibration, certificates | Drills, permits, access | Backups, checks, logs | Alarms, bypasses, drills |
| Retire | Safe removal | Access removed | Keys and data erased | Replacement tried |

The template has examples for many of these, not for all. The tool shows which fields are empty for you.
