## Windows

1. Download `loglens-windows-x64.zip` and extract it.
2. Run `loglens.exe` and keep its window open.
3. Open http://127.0.0.1:8787 in your browser.

The program isn't code-signed, so Windows may show a "Windows protected your PC" warning the first time. Choose **More info**, then **Run anyway**.

## Linux

For 64-bit Intel or AMD systems with glibc 2.35 or later, such as Ubuntu 22.04. It needs the `libwayland-client0` package.

```bash
tar -xzf loglens-linux-x64.tar.gz
./loglens/loglens
```

Then open http://127.0.0.1:8787. Saving threat intel API keys and opening `.evtx` files work only on Windows.

## Included

New in this version, in the new log view:

- Save, rename, clear and delete log sets.
- Prepare a Copilot prompt from the events you filtered, and keep the answer in Notes.
- Filter by the values of any imported field, and show only pinned events.
- Column presets and saved column layouts, shared with the current Logs tab. Show, hide or drag any column, and find one by an example value.
- Choose a time range, switch between UTC and local time, and see the chart colored by log type.
- Search, reorder or hide the filter lists, show all of a list's values, and remove a source.
- Pick rule values from the logs, edit a rule, or paste a list of values into one.
- Step through events with Previous and Next or the arrow keys, and resize the side panels.
- Filters are kept while you visit the rest of the case.

On the dashboard, the log event number now says how many log sets it covers. It counts all of them, while the Logs page shows one at a time. It also refreshes when you return to the page.

To try it, open a case, go to **Logs** and choose **Try the new, faster log view**.

Since version 0.1.0:

- Fast log storage and a new log view, with columns, pinning, CSV export, filter rules, imports, IOCs and ATT&CK tags.
- Imports that no longer lose rows, misread dates or show the wrong Windows user.
- Imported case packages can't run code, and oversized ones are refused.
- Changed or missing evidence is flagged in the case and in the Word report.
- Internal addresses are kept away from threat intel providers.
- Edits are kept when you close the tab, and coworkers' changes merge more reliably.

`SHA256SUMS.txt` lists the checksum of each download.
