# Log formats and time

How LogLens reads logs, what each source says about its times, and which format to use for anything else.

## How time is tracked
- Every event gets one time, stored as milliseconds in UTC. Sorting, filters, the timeline and reports all use it, so events
  from different sources line up.
- The original columns stay on the event. `LogLens time zone` records how the zone was known, and `LogLens time as logged`
  keeps the written time whenever the log did not settle the zone.
- An unknown zone is never guessed. The event is marked `UNKNOWN` until someone sets the zone for that file.
- The clock at the top, or **Show times in** on the Timeline tab, switches the display between UTC, Eastern (EST or EDT,
  whichever applied that day) and the PC's own time. Stored times and reports stay in UTC.

## What each source provides

| Source | Usual time format | Time zone | Ambiguous? |
|---|---|---|---|
| CrowdStrike | Unix time or ISO 8601 in `@timestamp` | UTC, documented | No |
| Microsoft Purview | ISO 8601 in `CreationTime` or `CreationDate` | UTC, documented | No |
| Google Admin console | Date and time, with or without an offset | The zone of the browser that made the export, or the one chosen there | **Yes**, unless the offset is included |
| Check Point | Varies by export | Not documented for this export | **Yes** |
| Windows `.evtx` and event XML | ISO 8601 ending in `Z` | UTC | No |
| Event Viewer or PowerShell saved as CSV | Regional format, such as `11/5/2026 9:15:00 AM` | Local time of the PC that made the file | **Yes**, and the order of day and month may be too |
| Syslog, older format | `Nov  5 14:02:00` | No year and no zone | **Yes**. Kept as text and not placed in time |
| Syslog, newer format, and most application logs | ISO 8601 | Given when the time ends in `Z` or an offset | Only without an offset |
| Web server access logs | `05/Nov/2026:14:00:01 -0500` | Always given | No |

The CrowdStrike, Purview and Google rows follow the vendor pages linked in `src/sources.rs`. The Check Point format could not
be confirmed from its documentation. If you have a real export, compare one event with the portal before relying on its zone.

## Recommended format for other logs
Use JSON Lines: one JSON object per line, in a `.jsonl` file. Unlike CSV it has no problems with commas, quotes or missing
columns, and unlike a single JSON list it can be appended to and checked line by line.

```json
{"timestamp":"2026-11-05T09:15:00-05:00","user":"user1@example.org","event":"Sign-in failed","ip":"203.0.113.9","description":"Wrong password"}
```

- `timestamp`: ISO 8601 **with an offset or `Z`**. This is the one field worth getting right.
- `user`, `event`, `ip`, `description`: shown as Actor, Event, IP and Detail.
- Any other field is kept, and can be searched, filtered and shown as a column.

CSV with column names works the same way. A plain text log is read one line per event when its first line starts with a date
and time, or is a web server access log. Lines without a time are added to the event before them.

For Event Viewer, save as `.evtx` or XML rather than CSV, because those keep the exact UTC time.
