# Data format

## Findings from another tool

Save this as `results.json` and import it. Only `fingerprint`, `title` and `file` are essential.

```json
{
  "results": [
    {
      "result": "confirmed",
      "finding": {
        "fingerprint": "a stable ID that stays the same between scans",
        "title": "Short name of the weakness",
        "cwe": "CWE-89", "rule": "the tool's rule ID",
        "file": "path, asset or device", "line": 0, "scope": "function, zone or component"
      }
    }
  ]
}
```

The fingerprint decides whether a finding is new or already known. Use the tool's own stable ID, or build one from the rule, the place and the affected item. Do not use a line number or a date.

## Status

| Status | Meaning | Who moves it on |
|---|---|---|
| open | Needs a fix or a decision | A skill proposes a fix, or a person decides |
| awaiting decision | A fix is proposed | A person |
| approved | The fix may be applied | The skill or person that applies it |
| fixed | Applied | A person or agent tests it |
| final review | The test passed | A person closes it, asks for a retest, or opens it again. The AI can, if a person allowed it for that item |
| closed | Approved, fixed, tested, and closed at the final review | Opens again if the finding returns |
| deferred, risk accepted | Postponed or accepted until a date | Opens again on that date |

## Metrics files

`poam_metrics.json` holds every number on the dashboard. `poam_metrics.prom` holds the same in Prometheus text format, for the node exporter's textfile collector and Grafana.

## Traceability

Each history entry holds the item, time (UTC), name, person or agent, where the information came from, action, values before and after, reason, evidence file name and its SHA-256, and a hash that includes the entry before it. Changing or removing an entry breaks the chain, and `audit` reports it.
