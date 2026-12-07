# LogLens

A local incident-response case tracker and log timeline viewer. LogLens runs on `127.0.0.1` and stores case data on your computer.

![LogLens case dashboard](./assets/loglens-demo.png)

## Features

- Organize investigations with case overviews, response checklists, notes, evidence, and timelines. Add optional report titles to evidence images while retaining their original uploaded filenames.
- Use a dashboard to filter open, closed, and archived cases; create Incident or Investigation cases and import case packages.
- Add IP addresses and investigator notes to timeline entries; search and filter the chronological event cards, expand details when needed, and switch between oldest-first and newest-first ordering.
- Review IOCs in searchable, type-filtered cards with temporary provider results and a larger, copyable handoff summary.
- Edit report sections with a live content preview, section-level QA states, and version-aware finalization before exporting Word. The DOCX keeps the installed template's banner and follows the preview's section order, metadata table, response narrative, IOC list, timeline/evidence tables, and titled image figures; page breaks can differ.
- Browse log events with configurable page sizes and direct page navigation, inspect and filter time ranges on a time-scaled chart, and search actor/IP/event facets as you type or open a searchable full-value picker. Source and log-type facets update from other active filters in both directions; counts reflect the filtered events. IP lists and IP/subject exclusions update results without pressing Enter.
- Drag checklist tasks to reorder them. Assisted response suggestions disappear from the suggestions list after being added.
- Show case status and severity with distinct colors on the dashboard and in case details; the dashboard highlights critical/high severity on each case card.
- Phishing reports accept multiple affected accounts, subjects, and senders without assuming a single recipient or confirmed interaction.
- Under **Profile → System settings → Playbooks**, edit playbook details, intake fields, simple task checklists, and per-section assisted-response suggestions. Tasks support sub-tasks and bold emphasis. Export/import playbooks, merge or replace them, or restore built-in defaults.
- Export and import complete case packages (`.zip`) from the Case handoff button beside the case tabs, including case details, checklists, timeline, IOCs, notes, evidence files, and imported log events. Linked case records and shared playbook settings are not bundled.
- Prepare a case-context prompt for manual copy/paste to Microsoft Copilot and import drafted sections for review.
- Notes expand to fit their contents, including text pasted into the working journal.
- Import CSV, JSON, JSONL, XML, and Windows EVTX logs. EVTX uploads are converted with Windows `wevtutil`.
- Search and filter events, inspect raw fields, and navigate between events.
- Explore entity networks, focused neighborhoods, event timelines, co-occurrence matrices, explicit source-to-destination flows, and IP locations from configured intel providers or a local GeoLite2 City database. City locations show an accuracy radius where available. AbuseIPDB's Check API provides reputation and network context, but not the city shown on its website or map coordinates; use GeoLite2 City for local city estimates. The location map uses CARTO's light basemap with OSM attribution; add a CARTO key in Profile. Capture a graph view as evidence for the DOCX report.
- Choose from eight browser-local appearance themes under **Profile → System settings → Appearance**, including the DFIRe-inspired Command theme with a subtle animated Aurora background. Respecting reduced-motion settings disables the animation. IP geolocation remains local; the map basemap loads CARTO tiles over the internet and does not send case IP indicators.
- Track indicators, add or remove IPs and actors directly from log events, and manually query configured VirusTotal, AbuseIPDB, and AlienVault OTX providers.
- Export investigation reports as Word documents and filtered log views as CSV.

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

No Node.js or frontend package manager is required. The browser UI is plain JavaScript embedded in the Rust application. On the first build, Cargo downloads the Rust dependencies listed in `Cargo.lock`, so an internet connection is needed.

### Compile and launch

From the repository folder:

```powershell
cargo test
cargo build --release
.\target\release\loglens.exe
```

The app opens at `http://127.0.0.1:8787`. To skip opening a browser:

```powershell
.\target\release\loglens.exe --no-browser
```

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
│   ├── main.rs              HTTP server, case model, APIs, persistence, log queries
│   ├── parse.rs             CSV/JSON/XML/EVTX ingestion and event normalization
│   ├── report.rs            Word/DOCX report generation from case data and template
│   └── intel.rs             Manual threat-intelligence lookups and key protection
├── static/index.html        Entire browser UI; no separate frontend build
├── assets/                  DOCX template, icon, screenshots, and map artwork
├── samples/                 Small sample log files for local testing
└── install-startup.ps1      Optional Windows start-at-logon setup
```

At runtime, the browser UI talks to the Axum server on `127.0.0.1`. Uploaded logs flow through `main.rs` into `parse.rs`, then normalized events and case data are saved under `%APPDATA%\LogLens\Cases` by default. The UI requests filtered/paged data from the case APIs. Playbooks and profile settings remain in the local `%APPDATA%\LogLens` settings folder. Report exports are assembled by `report.rs` using `assets/ir_template.docx`; threat-intelligence requests are separate and run only when explicitly started by the user.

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

The timestamp should include a timezone whenever possible: ISO 8601/RFC 3339 values such as `2026-03-08T14:30:00-05:00` or `2026-03-08T19:30:00Z` are converted to UTC. Unix epoch values in seconds, milliseconds, microseconds, or nanoseconds are also normalized to UTC milliseconds. A timestamp with no timezone is interpreted as UTC; convert source-local timestamps or attach their actual offset before importing, especially around daylight-saving changes. Windows EVTX timestamps normally include an explicit UTC marker and are handled by the EVTX importer.

The importer preserves the original fields and also extracts common timestamp, user, event, and IP field names into normalized columns. If automatic log-type detection does not fit an arbitrary source, choose a type manually during import; the source label identifies the file/export it came from. LogLens does not infer a timezone from a filename or source label.

### Offline IP city estimates

For offline city-level estimates, create a free GeoLite2 account with [MaxMind](https://www.maxmind.com/en/geolite2/signup), download the GeoLite2 City database, extract the `.mmdb` file from its archive, then upload it under **Profile → System settings → Data folder & local data**. LogLens validates the file and stores it in your local settings folder, separate from shared cases. The database is not bundled with the application or case packages; keep it updated by downloading and uploading a newer copy when available, and follow MaxMind's current license and attribution requirements.

IP lookups use only the local database and are limited to public IP addresses. No IPs are sent to MaxMind or another geolocation service. City-level IP locations are approximate and can identify an ISP, hosting provider, VPN, or network egress rather than a device's physical location. The map uses only coordinates explicitly returned by the local database or an intel provider; it does not invent country-centroid points.

The IP location map uses CARTO's light raster basemap, with visible attribution to OpenStreetMap contributors and CARTO. Add a CARTO basemap API key under **Profile → API keys & integrations**. CARTO documents a free tier for non-commercial use up to 5 million tile requests per month; review its current terms for your deployment. Map tile requests disclose your connection and requested map area to CARTO, but do not include case IP indicators. They require an internet connection and are subject to the provider's availability and usage limits.

## Threat-intelligence lookups

Configure API keys from **Profile → API keys**. Keys are encrypted with Windows DPAPI for the current Windows account. Lookups are manual: only selected indicators are sent to configured providers. Results are temporary and are not saved to cases or reports. Non-public IP addresses are skipped. Review each provider's terms and data-handling policies before submitting indicators.

## Data and privacy

Case folders are stored under `%APPDATA%\LogLens\Cases` by default, using readable folder names based on the case title plus a stable ID (for example, `Phishing-Investigation - c179...`). Under **Profile → System settings → Data folder & local data**, choose a SharePoint-synced parent folder (or its existing `Cases` folder) to use/create its `Cases` subfolder. Restart LogLens to switch, then use **Merge previous cases** to add the old local cases; the source remains untouched, identical cases are skipped, and conflicting case IDs stop the merge. The active folder shown in Profile is where LogLens reads and saves cases. Older source copies may remain at the previous location after a merge; verify the shared copies before removing old case folders. Only case data is shared: playbooks, appearance, GeoLite2, and API keys remain local to each Windows account. `LOGLENS_DATA` overrides startup storage and disables changing the folder in Profile.

SharePoint synchronization is file sync, not multi-user database coordination. Do not edit the same case from multiple running LogLens instances at once; simultaneous edits or sync conflicts can lose updates. A PIN is not used as authentication: each person's local Windows profile keeps their settings, and API keys encrypted for one Windows account cannot be opened by another. Use the Case handoff button beside the case tabs to transfer a case package when shared-folder use is not appropriate. LogLens listens on localhost; threat-intelligence lookups make external requests only when you explicitly start them.

## Start at logon (optional)

Copy `target\release\loglens.exe` and `install-startup.ps1` into one folder. In PowerShell, run `.\install-startup.ps1` from that folder. To remove the startup entry, run `.\install-startup.ps1 -Remove`.
