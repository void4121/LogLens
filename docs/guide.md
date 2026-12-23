# LogLens user guide

The [README](../README.md) shows how to get started. This guide covers the details.

- [Cases, tasks and playbooks](#cases-tasks-and-playbooks)
- [Work with logs](#work-with-logs)
- [Time zones](#time-zones)
- [Import other kinds of logs](#import-other-kinds-of-logs)
- [Indicators and lookups](#indicators-and-lookups)
- [The graph and the IP map](#the-graph-and-the-ip-map)
- [Reports](#reports)
- [Where your data is](#where-your-data-is)
- [Share cases with your team](#share-cases-with-your-team)
- [Hand a case to someone else](#hand-a-case-to-someone-else)
- [Settings](#settings)

## Cases, tasks and playbooks

A case is either an **Incident** or an **Investigation**. The playbook you pick fills in the first tasks, the intake questions and the suggested wording for the write-up. You can drag tasks into another order, and add a due date and a note to each.

To change the playbooks, open **Workspace → Playbooks**. You can edit, export and import them, or restore the built-in ones.

On the **Overview** tab, the response write-up has three modes:

- **Assisted** offers suggestions from the playbook. Replace the parts in `[brackets]`.
- **Manual** gives you plain text boxes.
- **Copilot** prepares a prompt that you copy into Microsoft Copilot yourself. You can then import its draft and review it. LogLens sends nothing.

**Notes**, at the end of the tabs, opens a journal that you can use from any tab.

## Work with logs

- **Search** looks in every field.
- **Filters** has two modes. **Assisted** builds rules such as "contains" or "does not equal". **Manual** takes one pattern per line to include or exclude. Put `=` before a value to match it exactly.
- **The panel on the left** lists users, IP addresses and event names with counts. You can add any other field from your logs. Values you pick within one field are combined with OR, and different fields with AND.
- **The chart** zooms in when you click a bar or drag across it.
- **Only this** and **Hide**, in the event details, filter by that value.
- **Pinned only** lists the events that are on the timeline.
- **Export CSV** saves the events that match your filters.
- **Columns** can be reordered by dragging their headers, and saved as a layout.

Use the arrow keys to move between events. In the event details you can also tag MITRE ATT&CK techniques. LogLens never adds these tags by itself. Windows events link to a Microsoft Learn search for their event ID.

### Keep separate sets of logs

New files go into **New log set**. To keep unrelated logs apart, choose **Manage** and save the current set under a name. That empties **New log set** for the next import. Timeline entries remember which set they came from.

## Time zones

LogLens shows times in UTC. Click the clock at the top to switch to your local time. Reports always use UTC.

Each event has a field called `LogLens time zone` that says how its zone is known. You can filter by it or show it as a column.

| Source | When the export leaves the zone out |
|---|---|
| CrowdStrike | `@timestamp` is UTC, as CrowdStrike documents. |
| Microsoft Purview | `CreationTime` and `CreationDate` are UTC, as Microsoft documents. |
| Google Admin console | Unknown. Google uses the zone of the browser that made the export, or the one chosen in the investigation settings. |
| Check Point Harmony | Unknown. Check Point does not document it for this export. |
| Windows EVTX | Always UTC. Exports made with Event Viewer or PowerShell use the PC's local time, so they are unknown. |
| Anything else | Unknown, unless a column name such as `Date (UTC)`, a time zone column or a second time column in the same file settles it. |

A time that states its own zone is always exact. When the zone is unknown, LogLens shows the time as if it were UTC and marks the event `UNKNOWN`. The field `LogLens time as logged` keeps what the log said.

**To set an unknown zone,** choose it during import, or later for each file under **Data → Time zones** in the panel on the left. LogLens allows for daylight saving time and moves the file's timeline entries too. Your choice never replaces a zone that the log states.

**To find out the zone,** look for an event whose real time you know, such as your own sign-in.

**Dates such as `03/04/2026`** are read in one order for the whole file. LogLens works out the order from the file, or you can choose it during import. If the file doesn't show which it is, LogLens reads the month first and warns you.

> **Don't open a CrowdStrike export in Excel before you import it.** Excel rounds the times, and they can't be recovered.

## Import other kinds of logs

If LogLens doesn't know a product, JSON or JSONL is usually easiest. Use one object per event, with a time, a user, an event name and an IP address:

```json
{
  "events": [
    {
      "timestamp": "2026-03-08T14:30:00-05:00",
      "user": "analyst@example.org",
      "event": "AuthenticationSucceeded",
      "ip": "203.0.113.25",
      "description": "Interactive sign-in",
      "source": "identity-provider",
      "fields": {
        "application": "Admin portal",
        "result": "success"
      }
    }
  ]
}
```

All original fields are kept. If the log type is wrong, choose it yourself during import. The source label says which file or system the events came from.

## Indicators and lookups

Add indicators on the **IOCs** tab, or from an event's details. **Seen in other cases** shows where else they turned up.

You can also save any value in an event as an **entity**. It appears in the graph, and you can turn it into an indicator later.

To look indicators up, add your API keys under **Workspace → API keys**. LogLens supports VirusTotal, AbuseIPDB and AlienVault OTX.

- Lookups run only when you start them, and only the indicators you choose are sent.
- Private IP addresses are skipped.
- Results are temporary. They are not saved in the case or the report.
- Check each provider's terms before you send anything sensitive.

The **IOC Registry** (the fingerprint icon at the top) keeps indicators across cases, with a classification, confidence, tags and notes.

## The graph and the IP map

The **Graph** tab has six views: the entity network, one entity and its neighbors, a timeline, a table of what appears together, traffic from source to destination, and IP locations. **Capture graph for report** saves the current view as evidence for the Word report.

The **IP locations** view takes two setup steps, both free to start:

1. **City estimates.** Create a [MaxMind account](https://www.maxmind.com/en/geolite2/signup), download the GeoLite2 City database and extract the `.mmdb` file. Install it under **Workspace → API keys → Offline IP city estimates**. Lookups then happen on your computer, and no IP addresses are sent anywhere. Install a newer copy from time to time, and follow MaxMind's license.
2. **The map background.** Create a [CARTO basemap key](https://carto.com/basemaps/apikey/) and save it on the same page. The map needs it to show any points. CARTO sees your connection and the area you view, but not the IP addresses in your case. Check that its current terms cover your use.

Locations are estimates. They often show an internet provider, a hosting company or a VPN, not the person.

## Reports

The **Report** tab puts each section next to a live preview. You can mark sections as reviewed and finalize the report. If something changes afterwards, LogLens tells you to review it again. Page breaks in Word can differ from the preview.

Evidence images can have a title for the report. The original file name is kept.

### Use your own report template

To use your organization's header, logo and footer, save a Word file as `ir_template.docx` in the [settings folder](#where-your-data-is). LogLens keeps its header, footer and styles and replaces the body. The file's author details are copied into every report, so clear them first if needed.

### New York State notifications

The NYSED and DHSES reports are off by default. Turn them on under **Workspace → Data folder → Optional reports**.

## Where your data is

| What | Where on Windows |
|---|---|
| Cases, logs and evidence | `%APPDATA%\LogLens\Cases`, or the folder you choose |
| Playbooks, API keys, GeoLite2 database, report template | `%APPDATA%\LogLens`, the settings folder |
| Theme, layout, columns and map key | Your browser |

On Linux, LogLens uses a folder named `data` inside the folder you start it from.

Each case has its own folder, named after its title and a short ID.

### Choose another folder

1. Open **Workspace → Data folder** and choose the folder. LogLens uses its `Cases` subfolder, or creates one.
2. Restart LogLens.
3. To bring your existing cases along, choose **Merge previous cases**. Identical cases are skipped, and the merge stops if two different cases have the same ID.

The old copies stay where they were. Check the new ones before you delete them.

## Share cases with your team

Several people can use one shared folder, either a network share or one that a service such as OneDrive syncs.

- LogLens reads a case again before every change. If a coworker saved first, both sets of changes are combined.
- If you both changed the same text, LogLens asks which version to keep.
- An open case refreshes by itself when a coworker's changes arrive and you have nothing unsaved.

**Know the limit:** LogLens can only combine changes that have finished syncing. If two PCs save the same case before that, the sync service keeps a second file, such as `case-PC2.json`, and the dashboard marks the case **Sync conflict**. Compare the two files before you delete either.

Everyone must use version 0.1.0 or later. Copies built before that overwrite each other's changes.

The Knowledge Base can be shared too, under **Workspace → Data folder**. Playbooks, the IOC Registry and API keys stay on each PC.

## Hand a case to someone else

Choose **Case handoff** on the Overview tab to export a case as a `.zip` file with its tasks, timeline, indicators, notes, evidence and logs. The other person chooses **Import case** on their dashboard. Links to other cases and your playbooks are not included.

## Settings

**Themes and layout.** The **Workspace** menu has three themes, two page widths and an animated background.

**Port and data folder.** Set these environment variables before you start LogLens:

| Variable | What it does |
|---|---|
| `LOGLENS_PORT` | Uses another port instead of 8787 |
| `LOGLENS_DATA` | Keeps cases and settings in this folder. You can't change the folder in the app while this is set. |

**Start with Windows.** Keep `loglens.exe` and `install-startup.ps1` in the same folder and run `.\install-startup.ps1` there in PowerShell. To undo it, run `.\install-startup.ps1 -Remove`.
