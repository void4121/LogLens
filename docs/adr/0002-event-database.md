# 0002 - Query logs from a local DuckDB copy

Date: 2026-12-23 · Status: replaced by [0005](./0005-one-log-view.md)

## Context
Every log query read all events of a log set into memory and scanned them. That is slow for large imports. A database is
faster, but the case folder may be on a network share or synced between PCs, and a live database there can be corrupted.
Not every team uses a sync service, so the design cannot rely on one either.

Measured with 500,000 synthetic events (238 MB) on a 4-core Linux machine: a page took 1.2 s before and 0.06 s with DuckDB,
a text search 2.9 s before and 0.2 s with DuckDB. After a restart, memory use was 78 MB instead of 1.5 GB. The first open of
that log set took 9 s.

## Decision
- `events.json` in the case folder stays the record. Its format does not change.
- Each PC keeps a DuckDB copy per log set in `%LOCALAPPDATA%\LogLens\log-cache`, or in `log-cache` under the settings
  folder where `LOCALAPPDATA` does not exist.
- The copy remembers the path, size and modified time of `events.json`. When they change, it is rebuilt.
- If the copy cannot be written, for example because a second LogLens has it open, it is kept in memory instead.
- Copies are deleted with their case or log set. Copies of cases that are no longer in the case folder are deleted at startup.

## Consequences
- The same design works for a local folder, a network share, a synced folder and a single shared server.
- Older versions of LogLens and existing case packages stay compatible.
- The first query after an import or a coworker's change waits for the rebuild.
- Case logs also exist outside the case folder on each PC, so protect that PC's disk as you would the case folder.
- Imports still rewrite `events.json` as a whole. One file per import would fix that, and can come later.
- DuckDB is compiled from source, so the first build is slow and the program is larger.
