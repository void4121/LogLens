# LogLens user guide

The [README](../README.md) shows how to get started. This guide covers the details.

- [Take the guided tour](#take-the-guided-tour)
- [Cases, tasks and playbooks](#cases-tasks-and-playbooks)
- [Import notes with an AI assistant](#import-notes-with-an-ai-assistant)
- [See where something came from](#see-where-something-came-from)
- [Possible duplicates](#possible-duplicates)
- [Know which logs to pull](#know-which-logs-to-pull)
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

## Take the guided tour

Choose **Workspace → Personalization**, then **Start the tour**. It walks through every tab with a made-up phishing case, highlights a part of the screen at each step and says how to use it.

- **Next** and **Back** move between steps. The list at the top of the box jumps to a part, such as **Logs**.
- You can click and type at any time. To look around without the box, close it, then choose **Continue the tour** at the top of the page.
- **End tour** removes the sample and takes you back to where you were.

The tour never opens or changes your own cases. Its sample is kept in a temporary folder, so don't put real work in it. Lookups, API keys and folder choices are off during the tour. What you choose under Personalization stays.

## Cases, tasks and playbooks

A case is either an **Incident** or an **Investigation**. The playbook you pick fills in the first tasks, the intake questions and the suggested wording for the write-up. You can drag tasks into another order, and add a due date and a note to each.

To change the playbooks, open **Workspace → Playbooks**. You can edit, export and import them, or restore the built-in ones.

On the **Overview** tab, **Fill in from case details** drafts the response write-up from what you have entered. It never changes text that is already there. The write-up has two modes:

- **Assisted** offers suggestions for that type of incident. Replace the parts in `[brackets]`.
- **Manual** gives you plain text boxes.

**Notes**, the page icon at the end of the tabs, opens a journal that you can use from any tab. Your notes are listed along a line, the newest first. You can format them with headings, lists and quotes. They are not in the report, but **Add to timeline** copies one to the timeline.

## Import notes with an AI assistant

**AI import**, beside **Case handoff** on the **Overview** tab, turns what the case already has, plus any team chat, notebook pages, ticketing notes and emails, into case details, a write-up, timeline events, indicators and tasks. It works with any assistant that can answer with text, such as ChatGPT, Claude, Copilot or Gemini.

1. Under **What to fill in**, choose the whole case or only the write-up. Then paste the notes you have and choose **Copy prompt**. The box is optional. Without notes, the assistant works from the case alone, for example to draft the write-up from the timeline, indicators and finished tasks. If your assistant can open chats, pages or tickets itself, name them under **Where else the assistant should look**.
2. Paste the prompt into the assistant, then paste its whole answer back into LogLens. Some assistants cut off long messages. In that case, choose **Save as a file** and attach the file instead.
3. Choose **Review the answer** and untick what you don't want. Nothing is in the case until you choose **Add to the case**.

**LogLens sends nothing itself.** Pasting the prompt shares your notes with that service, so use only an assistant that your organization allows. Unless you untick it, the prompt also includes what the case already has, but not its description, investigator notes, or notes on tasks and evidence. To share those too, tick the box below.

**To redo a write-up,** choose **Only the write-up: write it again**. The review shows the current text beside the new lines. Ticked lines replace all of the text in their section, and sections with nothing ticked stay as they are.

**Check the answer against your notes,** because assistants make mistakes. Items marked **Check** start unticked. They would replace something, look like something the case already has, or name an indicator that isn't in the case or the notes you pasted.

**Times** that don't state a time zone are kept as text until you choose the zone at the top of the review. So are times in a zone that LogLens can't place, such as CST, which means different things in different countries. Questions that the assistant could not settle go to the investigator notes.

**Undo** removes everything that was added, until you change something else in the case.

## See where something came from

Anything added from another part of LogLens has a small mark that says where it came from, such as **Findings**, **Trace back**, **Logs**, **Graph**, **Investigator notes** or **AI import**. Marks are on the **Overview**, **Tasks**, **Timeline**, **IOCs**, **Evidence** and **Report** tabs. On **Overview**, a closed section of the write-up shows the places its lines came from.

Click a mark to open that finding, trace, log event, graph or note. Use your browser's Back button to return. Marks without a link, such as **AI import** and **Playbook**, have no page to open. Marks are not in the exported report.

What someone typed is marked **Investigator**. Hold the pointer over a mark to see when it was added. Each kind of source has its own color. **New case** means it was filled in when the case was created. **Source not recorded** means it was added before LogLens kept track.

Older cases show a mark where it can be worked out, such as for events pinned from logs. In a text box, the text has the color of its mark. When you change a line that came from elsewhere, only what you added is marked **Investigator**. When you replace most of a line, all of it is yours.

## Possible duplicates

When two entries look alike, a **Possible duplicate** banner shows them side by side. It appears on the **Timeline** and **IOCs** tabs, and below the matching field on the **Overview** and **Report** tabs. Text boxes are checked when you stop typing.

- **Merge** makes one entry out of the two. On the timeline and for indicators, it keeps the details and notes of both.
- **Delete this one** removes only that entry.
- **Keep both** leaves them alone and doesn't ask about that pair again, for you or for coworkers who share the case.

**Undo** stays available until you change something else. LogLens never removes an entry by itself, because two similar events can both be real, such as repeated sign-ins.

Capitals, extra spaces and links written as `hxxp` or `[.]` don't count as differences. Timeline entries also match when they are within five minutes of each other and say nearly the same thing, unless they name different people or IP addresses. Two entries that describe the same thing in quite different words are not found.

## Know which logs to pull

On the **Logs** tab, choose **Log guide**. A window opens over the logs and lists what to pull from each tool, how to export it and how long it is kept.

1. Tick the tools that the customer uses.
2. Read the suggested logs. They follow the incident type, so payment fraud doesn't suggest endpoint logs. The others are still there, under **Not usually needed**.
3. Choose **Add request** on a log you want. LogLens fills in the affected accounts or computers from the case, and dates around the reported date. Change them as needed.
4. Set the request to **Requested** or **Received** as you go. If you need more people or a longer period later, choose **Ask for more**.

**LogLens suggests** marks a log that fits the incident type or what is in the case, and that nobody has requested yet. **Investigator requested** marks everything that you or a coworker asked for with **Add request** or **Ask for more**, here or from the graph, with the date.

Missing a tool? Choose **Add another tool** and enter its logs, one per line. Your browser remembers it for other cases.

### See what to pull next

When you find something new, LogLens compares it with the logs, timeline and requests in the case, and suggests what is missing. The suggestions are in three places:

- **Log guide**, under **Pull next**, for the whole case.
- **IOCs** tab: **Logs to pull** on an indicator.
- **Graph** tab: select a user, IP address or other node.

Each suggestion says who to ask for, which dates and why. Choose **Add request** to track it, or **Not needed** to stop seeing it. LogLens suggests a log when:

- the case doesn't have it, and nobody has asked for it
- an account used a suspicious IP address but isn't listed in the case
- an account's only events are from that address, so the rest of their activity may be missing
- an IP address was only seen with one account, so others may be affected
- the activity began before the log starts, or went on after it ends

Suggestions come only from the tools you ticked and those whose logs are already imported. They follow the incident type, except that a file hash always suggests endpoint logs. LogLens recognizes some exports, but not all. For the others it goes by your requests, so mark what you asked for. An empty log can also mean that nothing happened, so check before you ask again.

These are fixed rules. No AI is used, and no case data leaves your computer.

The guide sends nothing. The steps come from each vendor's public documentation, checked in December 2026. A note on the tool says when part of it could not be checked, and menus can change.

## Work with logs

- **Search** looks in every field.
- **Filters** has two modes. **Assisted** builds rules such as "contains" or "does not equal". **Manual** takes one pattern per line to include or exclude. Put `=` before a value to match it exactly.
- **The panel on the left** lists users, IP addresses and event names with counts. You can add any other field from your logs. Values you pick within one field are combined with OR, and different fields with AND.
- **The chart** zooms in when you click a bar or drag across it.
- **−** and **+**, next to the time range, zoom out and in one step at a time and keep your other filters. The steps suit the time you are looking at, from seconds to years. Point at a button to see its next step.
- **A link to an event**, such as **Logs** on the timeline, goes to that event and puts an orange border around it, among the other events of the same kind around that time. The kind and the time are ordinary filters. Use **−** to bring in more of them, or remove the kind to see everything that happened then. If you had other filters, **Bring back earlier filters** returns to them. Choose the **×** on its corner to remove the border. It also goes away when you open another tab.
- **Only this** and **Hide**, in the event details, filter by that value.
- **Pinned only** lists the events that are on the timeline.
- **Export CSV** saves the events that match your filters.
- **Columns** can be reordered by dragging their headers, and saved as a layout.

Use the arrow keys to move between events. Windows events link to a Microsoft Learn search for their event ID.

Open **MITRE ATT&CK** in the event details to see which techniques fit the event. The line shows them without opening it. **Matched by detection rules** lists the techniques of the rules that this event matches, with the name of each rule. It follows the Findings tab: rules you turned off and events you excluded are left out. It looks at one event at a time, so a pattern over several events, such as password guessing, is only on the Findings tab. **Tagged by hand** holds the techniques you add yourself. Only these are saved with the event.

### Keep separate sets of logs

New files go into **New log set**. To keep unrelated logs apart, choose **Manage** and save the current set under a name. That empties **New log set** for the next import. Timeline entries remember which set they came from.

## Findings and Trace back

The **Findings** tab checks every log in the case, in all log sets, and lists what is worth a look. A finding is a reason to look, not proof.

- Findings start closed, with the number of accounts or addresses in each. Click one to see them, why it matters and when it can be normal.
- **Keep** marks one that matters. **Dismiss** hides one that is normal, and it returns if more events arrive. Both are saved with the case. **Dismiss all** does this for an entire finding, except for what you kept.
- **Exclude** leaves out a source you trust, as described below.
- **Pin to timeline** adds an event to the timeline. Nothing is added by itself, and the report doesn't list findings. **Pinned to Timeline** then opens that entry and marks it.

### Leave out what you know is fine

Failed sign-ins from your own office can fill the list. Choose **Exclude**, above the findings, and enter what to leave out: an IP address, an account, an app, a computer or any other value in the logs. LogLens suggests the values that appear the most.

- It counts for **every finding**. An event is left out when one of its values is the same as yours.
- Use `*` for any text, such as `*@example.com`, or a range, such as `203.0.113.0/24`.
- **Look in** limits it to the IP address, the account or the event name. With **Any attribute**, excluding an account also hides what others did to it.
- It applies to **this case**, unless you choose **Every case on this computer**. Those are kept in the settings folder and aren't part of a case handoff.
- The events stay in the logs. You can trace them, but Trace back no longer counts them as a sign of an attack.

Be careful with your office's address: a stolen account that is used from the office won't show either. The same panel shows how many events each exclusion matches, and removes it.

### Trace back to the start

Enter something you know is bad: an account, IP address, link, domain, file hash, message ID or app. LogLens looks for events that share it, then for what those events share with others. It shows:

- the **likely start**, such as a message that arrived shortly before a stranger signed in
- each step in order, with how it is connected
- the rules that the value itself hit, with a link to each finding
- the other accounts, and whether they were probably used, opened the link, or only received the message
- what your logs can't show, such as a missing email log

**Trace back** is also on each finding and indicator. Event details have **Trace address** and **Trace account**. **Add to the write-up** puts the likely start under the attack vector on the Overview tab.

To return to the list, choose **All findings** or the Findings tab.

An address or app that many people use, such as the office's, is not followed. LogLens lists it instead. Check each step before you rely on it, because two events can share a value by chance.

### What was checked

This list shows how LogLens read each file and how many rules fit it:

| Coverage | Meaning |
|---|---|
| Checked | LogLens knows this export. |
| Checked in part | Something limits the result, such as columns that aren't confirmed, or missing times. The reason is next to it. |
| General checks only | LogLens doesn't know the product. It still looks for repeated failed sign-ins, new addresses and dangerous commands where the columns are recognized. |

If accounts or addresses are missing, [match the columns](#import-other-kinds-of-logs) of that file. If its time zone is unknown, [set it](#time-zones), so that its events can be compared with other files.

### Detection rules

Choose **Workspace → Detection rules**, or the link at the bottom of the Findings tab, to see every rule. Open one to read what it checks, when a match is normal, and its exact text.

- **Turn a rule off** with the switch beside it. This applies to every case on your computer. All rules are on at first.
- **Clues** are rules that never make a finding. Trace back uses them to tell the steps of an attack apart.
- A few checks compare several events, such as repeated failed sign-ins. Sigma can't do that, so they are written in Rust and the page shows that code.

### Your own rules

On the same page, choose **Write a rule**. The window has a guide, links, and a prompt for the AI assistant you already use. LogLens sends nothing itself. **Make my own version** on a rule starts from a copy of it. Turn the original off if you don't want both.

**Add rule files** takes Sigma rules as `.yml` files. Your rules are kept in the settings folder on your computer and used in every case. Rules for logs that LogLens can't import, and rules that count events over time, are listed as not in use.

A rule can apply to every log:

```yaml
title: Sign-in to the backup account
author: Your name
logsource:
  product: loglens
  service: any
detection:
  selection:
    LogLens.actor: backup@example.com
    LogLens.signin: success
  condition: selection
level: high
```

The common fields are `LogLens.actor`, `LogLens.event`, `LogLens.ip`, `LogLens.detail` and `LogLens.signin`. You can also use the column names of the log.

## Time zones

LogLens shows times in UTC. To switch to Eastern or your local time, click the clock at the top or use **Show times in** on the Timeline tab. Reports always use UTC.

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

If LogLens doesn't know a log, import it anyway. Then choose **Match the columns of a file** in the panel on the left, and pick which column holds the time, user, event, IP address and detail.

Excel files work, and so do plain text logs with one event per line. If you can choose the format, JSON or JSONL is usually easiest. [Log formats and time](./log-formats.md) says more about each source. Use one object per event, with a time, a user, an event name and an IP address:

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

Add indicators on the **IOCs** tab, or from an event's details. A panel beside the list sums up every indicator by type, ready to copy. The note you write on an indicator also appears in the Word report. **Seen in other cases** shows where else they turned up.

LogLens shows another case in this one when both have the same indicator. That is on the **Overview**, **IOCs** and **Graph** tabs. If the two don't belong together, choose **Unlink** there. They then stay out of each other, even if they share more later. Nothing in the other case is changed or removed. To link them again, open **Unlinked cases** on the **Overview** tab.

You can also save any value in an event as an **entity**. It appears in the graph, and you can turn it into an indicator later.

To look indicators up, add your API keys under **Workspace → API keys**. LogLens supports VirusTotal, AbuseIPDB and AlienVault OTX.

- Lookups run only when you start them, and only the indicators you choose are sent.
- Private IP addresses are skipped.
- Results are saved with the case and show when they were looked up, so nobody has to run them again. Choose **Look up again** for a fresh result.
- Failed lookups are not saved, and results are not added to reports.
- Check each provider's terms before you send anything sensitive.

The **IOC Registry** (the fingerprint icon at the top) keeps indicators across cases, with a classification, confidence, tags and notes.

## The graph and the IP map

The **Graph** tab has five views: the entity network, one entity and its neighbors, **How it spread** (how the attacker probably got in, and which accounts were affected), traffic from source to destination, and IP locations. **Capture graph for report** saves the current view as evidence for the Word report.

The **IP locations** view has a built-in map that needs no key or internet connection. It outlines every country, and the states or provinces of the United States, Canada, Brazil, Australia, China, India, Indonesia, Russia and South Africa. Dashed lines are disputed borders.

**To show city estimates,** create a free [MaxMind account](https://www.maxmind.com/en/geolite2/signup), download the GeoLite2 City database and extract the `.mmdb` file. Install it under **Workspace → API keys → Offline IP city estimates**. Lookups then happen on your computer, and no IP addresses are sent anywhere. Install a newer copy from time to time, and follow MaxMind's license.

**To add a detailed background,** create a [CARTO basemap key](https://carto.com/basemaps/apikey/) and save it under **Workspace → API keys**. CARTO sees your connection and the area you view, but not the IP addresses in your case. In December 2026, its free tier covered up to 5 million map requests a month for non-commercial use, or 1 million for a business. Check the current terms.

A hollow dot means that only the country is known, so it sits in the middle of that country.

Locations are estimates. They often show an internet provider, a hosting company or a VPN, not the person.

## Reports

The **Report** tab lists the sections, with an index to jump between them. In the index, green is reviewed and orange has changed since. **Live preview**, with the eye, shows the finished report beside what you edit. You can mark sections as reviewed and finalize the report. If something changes afterwards, LogLens tells you to review it again. Page breaks in Word can differ from the preview.

Evidence images can have a title for the report. The original file name is kept.

### Use your own report template

To use your organization's header, logo and footer, save a Word file as `ir_template.docx` in the [settings folder](#where-your-data-is). LogLens keeps its header, footer and styles and replaces the body. The file's author details are copied into every report, so clear them first if needed.

## Where your data is

| What | Where on Windows |
|---|---|
| Cases, logs and evidence | `%APPDATA%\LogLens\Cases`, or the folder you choose |
| API keys, GeoLite2 database, report template | `%APPDATA%\LogLens`, the settings folder |
| Playbooks | The settings folder, or a shared folder you choose |
| Theme, layout, columns, map key and tools added to the log guide | Your browser |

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

Update everyone together. An older version still opens the same cases, but saving one with it drops newer details such as saved lookups.

The Knowledge Base and playbooks can be shared too, under **Workspace → Data folder**. When two people change playbooks, their changes are combined. The IOC Registry and API keys stay on each PC.

## See what changed in a case

**Audit**, the clock icon beside the case tabs, opens a list of every change to the case, the newest first: what was changed, its text before and after, when, and on which computer. **Go to change** opens the place, as long as it is still in the case. Filter the list by tab, by person or with the search box.

**Undo** puts back what was there before, and **Redo** brings the change in again. Both are listed as changes too. If something was changed again later, undo the later change first, so that no work is lost. **Can't undo** has a **?** that says why. These can't be undone:

- Changes to log files, log sets, time zones, columns and ATT&CK techniques. Change them on the Logs tab.
- Adding or removing an evidence file. Its title, caption and **In report** can be undone.
- Lookup results, and the category of a case.
- Changes recorded by a version that had no Undo.

Also good to know:

- Text you type is saved as you go, and is listed as one change until you pause for 10 minutes. If more than 20 alike changes are made at once, such as adding a long list of indicators, they are one entry.
- LogLens has no sign-in. An entry shows the account that was signed in to the computer and the computer's name, not who was at the keyboard.
- The entries are files in the `history` folder of the case. Anyone who can open the case folder can edit them, so use the list to follow the work, not as proof.
- The list goes along when you hand a case over, including account and computer names, and text that was changed or removed. It is not in the report.
- Changes made before version 0.9.0, or by a coworker who still uses an older version, are not listed. Neither are exclusions that apply to every case, because they are not part of a case.

## Hand a case to someone else

Choose **Case handoff** on the Overview tab to export a case as a `.zip` file with its tasks, timeline, indicators, notes, evidence and logs. The other person chooses **Import case** on their dashboard. Links to other cases and your playbooks are not included.

## Settings

**Themes and layout.** **Workspace → Personalization** has three themes, two page widths and an animated background. It can also replace the row of case tabs with a menu that slides out from the left, which leaves more room on a small screen.

**Port and data folder.** Set these environment variables before you start LogLens:

| Variable | What it does |
|---|---|
| `LOGLENS_PORT` | Uses another port instead of 8787 |
| `LOGLENS_DATA` | Keeps cases and settings in this folder. You can't change the folder in the app while this is set. |

**Start with Windows.** Keep `loglens.exe` and `install-startup.ps1` in the same folder and run `.\install-startup.ps1` there in PowerShell. To undo it, run `.\install-startup.ps1 -Remove`.
