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

- **Logs** opens on its own page, with the same layout and tools as before. **Back to case** returns to the tab you came from.
- In the time chart, hover over a bar to see the number of events of each log type, and click it to zoom in. Dragging still works. A custom time range is listed with your filters, so you can remove it from there.
- In the event details, point at a value and choose **Only this** or **Hide** to filter the logs by it.
- **Pinned only** lists just the events you pinned to the case timeline.
