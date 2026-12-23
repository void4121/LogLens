# LogLens

A local incident-response case tracker and log timeline viewer. LogLens runs on `127.0.0.1` and stores case data on your computer.

![LogLens case dashboard](./assets/loglens-demo.png)

## Features

- Organize investigations with case overviews, response checklists, notes, evidence, and timelines. Add optional report titles to evidence images while retaining their original uploaded filenames.
- Use a dashboard to filter open, closed, and archived cases; create Incident or Investigation cases and import case packages.
- Add IP addresses and investigator notes to timeline entries; search and filter the chronological event cards, expand details when needed, and switch between oldest-first and newest-first ordering.
- Review case IOCs in a compact, searchable list; open an indicator's **All intel** panel for its details, observed-log relationships, and on-demand provider enrichment. Copy a case handoff summary, and track any imported or normalized log attribute as an entity with its source field and event references before promoting it to an IOC. Click the header's live UTC / Local time clock to change displayed timestamps; stored timestamps and exported reports remain UTC.
- Maintain a global IOC Registry with shared indicator records, classifications, confidence, analyst notes, case associations, and on-demand enrichment. Keep local procedures and incident-response notes in a persistent Knowledge Base with folders and pages.
- Center Overview, Tasks, and Timeline pages and choose Column or Wide page layouts from Workspace. The top bar provides IOC Registry and Knowledge Base icons, a live UTC/local clock, and a Workspace menu for API keys, Data folder, and Playbooks.
- Keep Knowledge Base articles in a shared folder, with drag-and-drop folder/page movement, safe rich-text formatting (bold, italic, underline, headings, and lists), and Word/TXT exports. Its translucent editor surface reveals the Aurora background when enabled. The IOC Registry uses a searchable table and dedicated indicator detail pages with TLP, tags, classification, confidence, case associations, and enrichment.
- Use the report live preview's paper background and formatting toolbar for bold, italic, underline, and alignment adjustments.
- Edit report sections with a live content preview, section-level QA states, and version-aware finalization before exporting Word. The DOCX keeps the installed template's banner and follows the preview's section order, metadata table, response narrative, IOC list, timeline/evidence tables, and titled image figures; page breaks can differ.
- Browse log events in separate per-case repositories so unrelated datasets can be switched without loading them together. The **New log set** is the active working set; **Manage** lets you switch repositories, save the working set with a name and optional description, rename or describe saved repositories, and delete them. Saving current logs stores them in a named repository, clears the working set, and leaves it selected for the next import. Repository selection, filters, and table settings stay local to each browser; timeline pins identify their repository and reopen the correct event. Configurable page sizes, direct page navigation, time-scaled charts, and facets across normalized and imported fields are available per repository. The default time window is all time; quick ranges cover the last hour through the last year, with custom ranges available. Search and removable active-filter chips stay visible above the table; a Search button sits beside the search field and Clear filters is at the far right. The Filters drawer contains Assisted field rules and Manual multiline include/exclude patterns. Add, remove, hide, and drag-reorder field facets; the Log data field picker searches imported field names in one dropdown and shows an example value from the logs. Select multiple values in any facet (OR within a facet, AND across fields and other filters) while keeping selected values visible and highlighted at the top of that facet's options. Resize the Logs sidebar, event details, and filter panel by dragging their side edges, including while pinned. The sidebar auto-fits field values to a capped width and remains manually resizable. Configure table columns in a dedicated picker with Recommended, Endpoint, Network, Files, Identity, and All fields presets; search imported fields, preview example values and population counts across the repository, and save reusable layouts. Reorder visible columns by dragging their headers. Use Assisted field rules (AND/OR, contains, not-contains, exact) or switch to Manual multiline include/exclude patterns. Pin the displayed page's unpinned events to the timeline or prepare a Copilot handoff from the Logs footer. Open an event to track any attribute as an entity. Source and log-type facets stay fixed below movable field facets, can be collapsed, and update from other active filters; counts reflect unique matching values. Log import, import settings, and repository-specific log clearing are grouped in a collapsible Data section.
- Preview the new, faster log view from the link on the **Logs** tab. It has the tools of the current **Logs** tab, on its own page: import files, search, choose a time range, filter by rules or by the values of any field, zoom the timeline, show, hide and reorder columns, use column presets and saved layouts, step through events, pin events and list only the pinned ones, add IOCs, entities and ATT&CK tags, prepare a Copilot prompt, export CSV, and save, rename, clear or delete log sets.
- Drag checklist tasks to reorder them. Assisted response suggestions disappear from the suggestions list after being added.
- Show case status and severity with distinct colors on the dashboard and in case details; the dashboard highlights critical/high severity on each case card.
- Phishing reports accept multiple affected accounts, subjects, and senders without assuming a single recipient or confirmed interaction.
- Under **Profile → System settings → Playbooks**, edit playbook details, intake fields, simple task checklists, and per-section assisted-response suggestions. Tasks support sub-tasks and bold emphasis. Export/import playbooks, merge or replace them, or restore built-in defaults.
- Export and import complete case packages (`.zip`) from the Case handoff button beside the case tabs, including case details, checklists, timeline, IOCs, notes, evidence files, and every log repository. Linked case records and shared playbook settings are not bundled.
- Prepare a case-context prompt for manual copy/paste to Microsoft Copilot and import drafted sections for review.
- Notes expand to fit their contents, including text pasted into the working journal.
- Import CSV, JSON, JSONL, XML, and Windows EVTX logs. EVTX uploads are converted with Windows `wevtutil`.
- Search and filter events, inspect raw fields, and navigate between events.
- Assisted filters let you search for fields and values, preview examples and matching event counts from imported logs, and choose a suggestion or enter a custom value. Manual include/exclude literals match substrings by default (`=value` requests an exact match). To find the event ID lookup and ATT&CK controls, open a log row: Event Details shows a Microsoft Learn search link when a Windows Event ID is present, and a MITRE ATT&CK techniques panel where analysts can add or remove persistent tags. Tags are not inferred from event IDs.
- Search event fields in the Log data panel, choose all columns or Time only, and use data-aware recommended layouts that include an Email preset.
- Explore entity networks, focused neighborhoods, event timelines, co-occurrence matrices, explicit source-to-destination flows, and IP locations from configured intel providers or a local GeoLite2 City database. City locations show an accuracy radius where available. AbuseIPDB's Check API provides reputation and network context, but not the city shown on its website or map coordinates; use GeoLite2 City for local city estimates. The location map uses CARTO's light basemap with OSM attribution; add a CARTO key in Profile. Capture a graph view as evidence for the DOCX report.
- Choose from three browser-local appearance themes under **Profile → System settings → Appearance**, including the DFIRe-inspired Command theme with a subtle animated Aurora background across the app. Respecting reduced-motion settings disables the animation. IP geolocation remains local; the map basemap loads CARTO tiles over the internet and does not send case IP indicators.
- Track indicators, add or remove IPs and actors directly from log events, and manually query configured VirusTotal, AbuseIPDB, and AlienVault OTX providers.
- Export investigation reports as Word documents and filtered log views as CSV.

## Download

Ready-made Windows and Linux programs are on the [releases page](https://github.com/void4121/LogLens/releases). To publish a new version, change `version` in `Cargo.toml`, run `cargo build` so `Cargo.lock` matches, and update `docs/release-notes.md`. Once that is merged to `main`, GitHub tests, builds and publishes it.

## Build and run (Windows)

### Prerequisites

1. Install the Rust toolchain from [rustup.rs](https://rustup.rs/). Choose the **MSVC** toolchain (`x86_64-pc-windows-msvc`) when prompted. If Rust is already installed, verify it in PowerShell:

   ```powershell
   rustup show
   rustc --version
   cargo --version
   ```

2. Install [Visual Studio Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/) or Visual Studio Community. In the installer, select **Desktop development with C++** and include an MSVC x64/x86 build toolset and a Windows 10 or 11 SDK. LogLens needs the MSVC linker; `build.rs` also uses the SDK's `rc.exe` to embed the application icon.

3. Use a regular PowerShell window if the MSVC tools are on `PATH`. If `link.exe` or `rc.exe` cannot be found, open **Developer PowerShell for VS 2022** from the Start menu and run the build there.

Node.js is not required to build LogLens, because the built web files are part of the repository. You only need it to change the new log view in `web/` (see [AGENTS.md](./AGENTS.md)). On the first build, Cargo downloads the Rust dependencies listed in `Cargo.lock`, so an internet connection is needed. The first build also compiles the DuckDB database, which can take 10 minutes or more. Later builds reuse it.

### Compile and launch

From the repository folder:

```powershell
cargo test
cargo build --release
.\target\release\loglens.exe
```

To try changes often on your own computer, use `cargo build --profile local` instead. The first build still compiles the DuckDB database, which is slow, but later ones only recompile LogLens. The program is then `target/local/loglens.exe`.

The app runs at `http://127.0.0.1:8787` without opening a browser automatically. Keep the command window open while using it; press **Ctrl+C** there to stop the app.

Set `LOGLENS_PORT` to choose another port. The Windows executable embeds the icon at `assets/favicon.ico`.

### Common build errors

- **`link.exe` not found:** install the MSVC C++ build tools and build from Developer PowerShell for Visual Studio.
- **`rc.exe` not found:** add a Windows 10/11 SDK in Visual Studio Installer, then reopen the terminal.
- **Crate download errors:** verify network access and retry `cargo build --release`.

## Project structure and runtime flow

```text
LogLens/
├── Cargo.toml, Cargo.lock   Rust package metadata and pinned dependencies
├── build.rs                 Embeds the Windows icon using the Windows SDK
├── src/
│   ├── main.rs              HTTP server and route list; see ARCHITECTURE.md for the other modules
│   ├── event_db.rs          Local DuckDB copy of each log set, for fast log queries
│   ├── parse.rs             CSV/JSON/XML/EVTX ingestion and event normalization
│   ├── sources.rs           Columns and time zone rules of each vendor's export
│   ├── times.rs             Reading times and working out their time zone
│   ├── report.rs            Word/DOCX report generation from case data and template
│   └── intel.rs             Manual threat-intelligence lookups and key protection
├── static/index.html        Current browser UI
├── web/                     New React UI, starting with the log view (built files in web/dist)
├── docs/adr/                Design decisions
├── assets/                  DOCX template, icon, screenshots, and map artwork
├── samples/                 Small sample log files for local testing
└── install-startup.ps1      Optional Windows start-at-logon setup
```

At runtime, the browser UI talks to the Axum server on `127.0.0.1`. Uploaded logs flow through `logs.rs` into `parse.rs`, then normalized events and case data are saved under `%APPDATA%\LogLens\Cases` by default. The UI requests filtered/paged data from the case APIs. Playbooks and profile settings remain in the local `%APPDATA%\LogLens` settings folder. Report exports are assembled by `report.rs` using `assets/ir_template.docx`; threat-intelligence requests are separate and run only when explicitly started by the user.

See [ARCHITECTURE.md](./ARCHITECTURE.md) for additional implementation notes and API details.

## Use

Create a case, then use its **Logs** tab to import log files. Log type is detected automatically when possible; use the type selector to override detection. Select a source label to group uploads.

Click an event to inspect its fields. Use **Previous/Next** or the arrow keys to move through events. Add relevant events to the case timeline, and use the IOCs tab to record indicators.

### Log formats and timestamps

LogLens accepts CSV, JSON, JSONL, XML, and Windows EVTX. For arbitrary sources, JSON or JSONL is usually easiest: use one object per event and include recognizable timestamp, actor, event/action, and IP fields. For example:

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

**Time zones.** LogLens shows every time in UTC and records where each event's time zone came from in the field `LogLens time zone`, which you can filter by or show as a column:

| Source | When the export leaves the zone out |
|---|---|
| CrowdStrike | `@timestamp` is UTC, as CrowdStrike documents. |
| Microsoft Purview | `CreationTime` and `CreationDate` are UTC, as Microsoft documents. |
| Google Admin console | Unknown. Google shows times in the zone of the browser that made the export, or the one chosen in the investigation settings. |
| Check Point Harmony | Unknown. Check Point does not document it for this export. |
| Windows EVTX | Always UTC. Exports made with Event Viewer or PowerShell use the PC's local time, so they are unknown. |
| Anything else | Unknown, unless a column name such as `Date (UTC)`, a time zone column, or a second time column in the same file settles it. |

A time that states its zone or offset, or is a Unix or Windows file time, is always exact. When the zone is unknown, the time is shown as if it were UTC, the event is marked `UNKNOWN`, and `LogLens time as logged` keeps what the log said. If you know the zone, choose it during import, or set it afterwards for each file under **Import and time zones** in the new log view. That also works for logs imported before this version, follows daylight saving time, and moves the file's timeline entries. A zone you choose never overrides one that the log states.

To find an unknown zone, look for an event whose real time you know, such as your own sign-in. Do not open a CrowdStrike export in Excel before importing it: Excel rounds its times, and they cannot be recovered.

Dates such as `03/04/2026` are read in one order for the whole file. LogLens works out the order from the file, or you can choose it during import. If the file does not show which order it uses, LogLens reads the month first and warns you.

The importer preserves the original fields and also extracts common timestamp, user, event, and IP field names into normalized columns. In a log event’s details, any imported or normalized attribute can be saved as an entity with its field name and linked event IDs; matching entity values reuse existing user, IP, or IOC graph nodes while retaining their field provenance. Entities can be explicitly promoted to IOCs. If automatic log-type detection does not fit an arbitrary source, choose a type manually during import; the source label identifies the file/export it came from.

### Offline IP city estimates

For offline city-level estimates, create a free GeoLite2 account with [MaxMind](https://www.maxmind.com/en/geolite2/signup), download the GeoLite2 City database, extract the `.mmdb` file from its archive, then upload it under **Profile → System settings → Data folder & local data**. LogLens validates the file and stores it in your local settings folder, separate from shared cases. The database is not bundled with the application or case packages; keep it updated by downloading and uploading a newer copy when available, and follow MaxMind's current license and attribution requirements.

IP lookups use only the local database and are limited to public IP addresses. No IPs are sent to MaxMind or another geolocation service. City-level IP locations are approximate and can identify an ISP, hosting provider, VPN, or network egress rather than a device's physical location. The map uses only coordinates explicitly returned by the local database or an intel provider; it does not invent country-centroid points.

The IP location map uses CARTO's light raster basemap, with visible attribution to OpenStreetMap contributors and CARTO. Add a CARTO basemap API key under **Profile → API keys & integrations**. CARTO documents a free tier for non-commercial use up to 5 million tile requests per month; review its current terms for your deployment. Map tile requests disclose your connection and requested map area to CARTO, but do not include case IP indicators. They require an internet connection and are subject to the provider's availability and usage limits.

## Threat-intelligence lookups

Configure API keys from **Profile → API keys**. Keys are encrypted with Windows DPAPI for the current Windows account. Lookups are manual: only selected indicators are sent to configured providers. Results are temporary and are not saved to cases or reports. Non-public IP addresses are skipped. Review each provider's terms and data-handling policies before submitting indicators.

## Data and privacy

Case folders are stored under `%APPDATA%\LogLens\Cases` by default, using readable folder names based on the case title plus a stable ID (for example, `Phishing-Investigation - c179...`). Under **Profile → System settings → Data folder & local data**, choose any other folder (or its existing `Cases` folder): one on this PC, on a network share, or one that a service such as OneDrive syncs. LogLens uses or creates its `Cases` subfolder. Restart LogLens to switch, then use **Merge previous cases** to add the old local cases; the source remains untouched, identical cases are skipped, and conflicting case IDs stop the merge. The active folder shown in Profile is where LogLens reads and saves cases. Older source copies may remain at the previous location after a merge; verify the shared copies before removing old case folders. Only case data is shared: playbooks, appearance, GeoLite2, and API keys remain local to each Windows account. `LOGLENS_DATA` overrides startup storage and disables changing the folder in Profile.

### Working on the same cases as a team

Several people can each run LogLens on one shared folder, either a network share or a synced folder. LogLens re-reads a case before every change. If a coworker saved first, their changes and yours are combined. If you both changed the same text, LogLens asks which version to keep. An open case also refreshes by itself when a coworker's changes arrive and you have nothing unsaved.

LogLens can only combine changes that have finished syncing. If two PCs save the same case before syncing, the sync service keeps a second file such as `case-PC2.json`, and the dashboard marks the case with **Sync conflict**. Compare the two files in the case folder before deleting either one. Everyone sharing a folder must run this version or later, because older versions still overwrite each other.

A PIN is not used as authentication: each person's local Windows profile keeps their settings, and API keys encrypted for one Windows account cannot be opened by another. Use the Case handoff button beside the case tabs to transfer a case package when shared-folder use is not appropriate. LogLens listens on localhost and refuses requests that come from other websites; threat-intelligence lookups make external requests only when you explicitly start them.

### Your own report template

Word reports use the neutral template in `assets/ir_template.docx`. To use your organization's header, logo, and footer, save a Word file as `ir_template.docx` in the settings folder shown in Workspace settings (`%APPDATA%\LogLens` by default). LogLens keeps its header, footer, and styles and replaces the body. Its author properties are copied into every report, so clear them first if needed.

The New York State notifications (NYSED and DHSES) are off by default. Turn them on under **Data folder & local data → Optional reports**.

## Start at logon (optional)

Copy `target\release\loglens.exe` and `install-startup.ps1` into one folder. In PowerShell, run `.\install-startup.ps1` from that folder. To remove the startup entry, run `.\install-startup.ps1 -Remove`.
