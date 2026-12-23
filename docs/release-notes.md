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

**If you share a folder with other people, update everyone together.** An older version still opens the same cases, but saving one with it drops the newer details, such as saved lookups.

New in 0.5.0:

- **Faster:** the graph opens right away instead of waiting for the logs of every other case. The moving background is smoother, most of all in Firefox.
- **Map:** IP locations show on a built-in map with country borders and, for nine large countries, states or provinces. It needs no key and no internet connection. Addresses known only by country are hollow, so they aren't mistaken for exact places.
- **Lookups are saved:** threat intelligence results stay with the case, with the time of the lookup. Choose **Look up again** to refresh one.
- **Indicators:** a panel beside the list sums up every indicator in the case, and checked results copy as clean text. The full Word report includes the notes you write on them.
- **Timeline:** times can be shown in Eastern time. Entries show their details and "Why is this meaningful?" without opening them.
- **Write-up:** **Fill in from case details** drafts the response write-up, which you can then edit. Each incident type has its own recommendations.
- **Playbooks** open as a readable page, and you edit them row by row. A team can keep them in a shared folder.
- **Plain text logs** can be imported.
