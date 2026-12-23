# 0005 - Speed up the original log view instead of replacing it

Date: 2026-12-23 · Status: accepted · Replaces 0002 and 0003

## Context
Version 0.2.0 added a second, faster log view in React, with a DuckDB copy of the logs. Testing on real cases showed two
problems. Analysts rely on the layout and tools of the original view, and a copy of it would always miss something. DuckDB
also made a first build take most of an hour, where LogLens alone takes a few minutes.

The original view was slow for simpler reasons. One query read every event about eight times, on one processor core, and
copied each value to compare it.

## Decision
- Keep one log view: the original, in `static/index.html`.
- Answer each query in one pass, split over the processor cores (`src/log_query.rs`). Results stay exactly the same.
- Remove DuckDB, the React front end and their API routes. Log copies left by 0.2.0 are deleted at startup.

Measured with 124,000 synthetic events of 26 fields on a 4-core Linux machine, before and after:

| Query | Before | After |
|---|---|---|
| Page of 200 events | 0.50 s | 0.11 s |
| Search every field | 1.85 s | 0.12 s |
| Six added field lists | 1.19 s | 0.29 s |

## Consequences
- The selected log set is held in memory: about 600 MB for the log set above. A database would use less, so look at this
  again before one shared server holds many people's logs at once.
- Opening a log set still reads its whole file first, about 3 s for the log set above.
- The program is a single file of about 14 MB instead of 62 MB.
