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

New in this version:

- The original **Logs** page is faster. With 124,000 events, a search takes about half a second instead of more than two.
- The separate log view from 0.2.0 is gone, so there is one Logs page again, with every tool it had. Database copies of your logs that 0.2.0 kept on this PC are deleted when LogLens starts. Cases don't change.
- A "?" follows a time whose log did not state a time zone. Set the zone of a file in the Log data panel, under **Data**, **Time zones**.
- The program is much smaller.
