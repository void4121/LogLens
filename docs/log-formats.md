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
| AWS CloudTrail, JSON | ISO 8601 in `eventTime` | UTC, documented | No |
| Check Point Harmony, portal logs and email events | Varies by export | Not documented for these exports | **Yes** |
| Cisco Duo, JSON from the Admin API | ISO 8601 in `isotimestamp` | Given in the time | No |
| CrowdStrike, event search | Unix time or ISO 8601 in `@timestamp` | UTC, documented | No |
| Google Admin console | Date and time, with or without an offset | The zone of the browser that made the export, or the one chosen there | **Yes**, unless the offset is included |
| Microsoft Defender, advanced hunting | Excel date, or date and time, in `Timestamp` | The zone chosen in the Defender portal's settings | **Yes**, unless the offset is included |
| Microsoft Entra ID, JSON | ISO 8601 in `createdDateTime` or `activityDateTime` | UTC, documented | No |
| Microsoft Purview | ISO 8601 in `CreationTime` or `CreationDate` | UTC, documented | No |
| Proofpoint TAP, JSON from the SIEM API | ISO 8601 in `messageTime` or `clickTime` | Given in the time | No |
| Windows `.evtx` and event XML | ISO 8601 ending in `Z` | UTC | No |
| Event Viewer or PowerShell saved as CSV | Regional format, such as `11/5/2026 9:15:00 AM` | Local time of the PC that made the file | **Yes**, and the order of day and month may be too |
| Lines of `name=value` pairs | Often `date=` and `time=`, with `tz=` or `eventtime=` | Given when the line has one of the last two | Only without them |
| Syslog, older format | `Nov  5 14:02:00` | No year and no zone | **Yes**. Kept as text and not placed in time |
| Syslog, newer format, and most application logs | ISO 8601 | Given when the time ends in `Z` or an offset | Only without an offset |
| Web server access logs | `05/Nov/2026:14:00:01 -0500` | Always given | No |

The product rows follow the vendor pages linked in `src/sources.rs`. They were tested with made-up files, not real exports, so
compare one event with the product before you rely on a new kind of export. The time zone of Check Point's exports could not be
confirmed from its documentation.

## Not confirmed yet
LogLens has no special support for these, because their exact export format could not be confirmed from public documentation.
They are imported like any other log: every column is kept, and the log type is `unknown` unless the file name says more. Check the
time, user, event and IP address, and [match the columns](#match-the-columns) if one is missing or wrong.

- AWS CloudTrail, CSV download
- Cisco Secure Firewall Management Center (formerly Firepower Management Center)
- CrowdStrike detections
- Fortinet FortiGate and FortiAnalyzer
- Microsoft Defender incidents and alerts
- Microsoft Entra ID, CSV download. Use the JSON download instead
- Okta
- Palo Alto Networks
- SentinelOne
- Splunk
- Stellar Cyber

The rules on the Findings tab cover these products too, but may miss events in them for the same reason. **What was checked** says so for each file.

## Match the columns
For a log that LogLens doesn't know, choose **Match the columns of a file** on the Logs tab, under **Data**. Pick which column holds the
time, user, event, IP address and detail. The original columns stay, the choice is saved on the events, and **Work it out** undoes it.
If the time changes, timeline entries made from those events move too. The choice covers one imported file, so repeat it for the next one.

## Files that hold more than one list
- **Excel:** the first sheet with data is read, and the import names any others. The first row must hold the column names. Excel dates
  have no time zone.
- **JSON:** events inside a common wrapper, such as `Records`, `value`, `data` or `results`, are read one by one. If LogLens finds a
  list it doesn't know, it imports one event and says so.
- **Compressed files** (`.zip`, `.gz`): extract them first.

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
