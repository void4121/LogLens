# LogLens

**Work a security incident from the first log file to the finished report, on your own computer.**

LogLens keeps the case, the logs, the timeline and the Word report in one place. It is a single program that you use in your browser. There is no server to set up and no account to create.

![The Logs tab, with a chart of events over five days, a list of users and IP addresses, and the events below](./docs/images/logs.png)

*All screenshots use made-up data.*

## How it works

1. **Create a case** and pick a playbook, such as phishing or malware. It gives you a task list to start from.
2. **Import your logs.** LogLens lines up the times from different products.
3. **Search and pin.** Find the events that matter and pin them to the timeline.
4. **Export the report** as a Word document.

## Get started

1. Download the Windows or Linux file from the [releases page](https://github.com/void4121/LogLens/releases) and extract it.
2. Run `loglens.exe` (on Linux, `./loglens`) and keep its window open.
3. Open <http://127.0.0.1:8787> in your browser and choose **New case**.
4. Open the case's **Logs** tab and drop your log files into the panel on the left. If the panel is closed, choose **Log data** first.

Windows may warn you the first time, because the program isn't code-signed. Choose **More info**, then **Run anyway**. To stop LogLens, press **Ctrl+C** in its window.

New to LogLens? Choose **Workspace → Personalization → Start the tour** to see every part of it with a made-up case.

No logs at hand? Try the small files in [`samples`](./samples).

## What you can do

### Keep track of every case

See what is open, how serious it is and who leads it. The search box looks through every case for an IP address, user, file hash or word.

![The dashboard, with cases marked by status and severity](./docs/images/dashboard.png)

### Find what happened in the logs

Search every field, filter by user or IP address, or click a bar in the chart to zoom in. Open an event to see all its details, then pin it to the timeline or save its IP address as an indicator.

![A search for one IP address, with an inbox rule event open beside the results](./docs/images/event.png)

### See what stands out, and where it began

The **Findings** tab checks every imported log with rules and lists what is worth a look. **Trace back** starts from something you know is bad, such as an IP address, and follows it across all logs to the likely start and to the other accounts it reached. You can add your own [Sigma](https://sigmahq.io) rules.

![Trace back, from one IP address to the phishing message that came first](./docs/images/trace-back.png)

### Build the timeline

Pinned events and your own entries appear in order, in UTC, Eastern or your local time. Use **Why is this meaningful?** to explain why each one matters.

![The timeline, where each entry says what happened and why it matters](./docs/images/timeline.png)

### See how things connect

The graph shows which users, IP addresses, domains and files appear together, and which other cases share them.

![The graph, with one stolen account linked to IP addresses, a web address and a file](./docs/images/graph.png)

The built-in map outlines countries and states and shows where IP addresses are likely to be. It works offline once you add a [free location database](./docs/guide.md#the-graph-and-the-ip-map).

![The map, with IP addresses marked in the Americas and Europe](./docs/images/map.png)

### Write the report

Choose **Fill in from case details** on the Overview tab to draft the write-up. Then edit each section next to a live preview and export to Word. You can use [your own template](./docs/guide.md#use-your-own-report-template).

![The report editor, with sections on the left and the preview on the right](./docs/images/report.png)

### And more

- **Log guide:** on the Logs tab, tick the tools a customer uses to see which logs to pull, for whom and for which dates, and track what you have asked for. When you find a new IP address or account, it suggests which logs are still missing.
- **AI import:** turn chat messages, notebook pages, ticketing notes and emails into case details, a write-up, timeline events, indicators and tasks with the AI assistant you already use. You approve each item, and LogLens sends nothing itself.
- **Evidence:** store screenshots and files with the case. Each file gets a SHA-256 fingerprint, so you can check later that it hasn't changed.
- **Threat intelligence:** look up indicators in VirusTotal, AbuseIPDB and AlienVault OTX with your own API keys. Results are saved with the case.
- **Knowledge Base and IOC Registry:** keep procedures and known indicators for use in every case.
- **Case handoff:** export a whole case as one `.zip` file for someone else to import.

## Which logs it reads

LogLens reads **CSV, Excel, JSON, JSONL, XML, Windows EVTX and plain text** files. It recognizes these exports and knows where their details are:

| Product | Are its times clear? |
|---|---|
| AWS CloudTrail (JSON) | Yes, always UTC |
| Check Point Harmony | Only if the export states a time zone |
| Cisco Duo (JSON) | Yes |
| CrowdStrike event search | Yes, always UTC |
| Google Admin console | Only if the export states a time zone |
| Microsoft Defender advanced hunting | Only if the export states a time zone |
| Microsoft Entra ID (JSON) | Yes, always UTC |
| Microsoft Purview (Microsoft 365 audit log) | Yes, always UTC |
| Proofpoint TAP (JSON) | Yes |
| Windows EVTX files | Yes, always UTC |

Other logs work too, and you can [match their columns yourself](./docs/log-formats.md#match-the-columns). When a time zone isn't clear, LogLens marks the event instead of guessing, and you can [set the zone yourself](./docs/guide.md#time-zones). [Log formats and time](./docs/log-formats.md) has the details for each source, and lists the products whose format isn't confirmed yet.

EVTX files can only be opened on Windows.

## Your data stays with you

- LogLens accepts connections only from your own computer.
- Cases are ordinary files. On Windows they are in `%APPDATA%\LogLens\Cases`, and you can choose another folder.
- Your logs are never uploaded. LogLens goes online only for lookups that you start, which send the indicators you choose, and for the optional detailed map, which sends none.
- API keys for lookups are encrypted for your Windows account. Saving them works only on Windows.

There are no logins, so anyone who can open the case folder can read the cases. Protect that folder as you would any other sensitive data.

## Working as a team

Each person runs LogLens on their own PC and points it at the same shared folder, such as a network share or OneDrive. Changes from two people are combined, and LogLens asks you when both edited the same text. Read [how sharing works](./docs/guide.md#share-cases-with-your-team) before you start, because changes can only be combined after they finish syncing.

## Learn more

- [User guide](./docs/guide.md): the log guide, time zones, filters, sharing, the IP map, report templates and starting with Windows
- [Build it yourself](./docs/building.md): build steps and common errors
- [ARCHITECTURE.md](./ARCHITECTURE.md) and [AGENTS.md](./AGENTS.md): how the code is organized
