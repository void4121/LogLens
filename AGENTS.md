# AGENTS.md: guide for people and AI tools changing this code

**What this is:** a case manager and log review tool for incident response. One Rust program serves the
web pages and the API on `127.0.0.1`. Details are in [ARCHITECTURE.md](./ARCHITECTURE.md).

**Stack:** Rust + Axum | JSON case files + DuckDB for log queries | React + Vite + TypeScript (strict) + Tailwind 4,
replacing `static/index.html` one screen at a time.

## Where do I put X?
| I want to... | Put it in |
|---|---|
| read a new file format | `src/parse.rs` |
| support a new product's export | a profile in `src/sources.rs`, with a link to what the vendor says about time zones |
| read a new way of writing times | `src/times.rs` |
| change how logs are searched or counted | `src/event_db.rs` (new log view), `src/filters.rs` (current one) |
| add an API route | the module for that area, then list it in `src/main.rs` |
| change what a case stores | `src/model.rs`. Older case files must still open, so give new fields a default |
| change how cases are read or saved | `src/case_store.rs` and `src/sync.rs` |
| change a new screen | `web/src/`, then `npm run build` in `web/` and commit `web/dist` |
| change a current screen | `static/index.html` |
| change the Word report | `src/report.rs` |
| record a design decision | `docs/adr/NNNN-title.md` |

## Rules
1. Case files are the record. DuckDB holds a copy that can be deleted at any time.
2. The case folder can be local, on a network share, or synced by any service. Never require one of them, and never
   put a live database in it.
3. Write case files through `sync::write_atomic`, and check the revision first. Other people may be saving the same case.
4. Listen on `127.0.0.1` only until logins exist, and keep `src/guard.rs` in front of every route.
5. Never build SQL from user input. Bind values.
6. Never treat a time without a zone as certain. Label it, and keep what the log said (docs/adr/0004).
7. API keys are never logged or returned by the API.
8. No real logs, names, companies or internal addresses in code, samples, tests, screenshots or commits.
   Use `example.com` and the documentation IP ranges.

## Commands
- `cargo test` runs the backend tests. The first run compiles DuckDB, which can take 10 minutes or more.
- `node --test tests/merge.test.js` tests how two people's edits are combined.
- `cargo run` starts LogLens at http://127.0.0.1:8787. Set `LOGLENS_DATA` to a scratch folder first.
- `npm ci`, then `npm run dev` in `web/` serves the new screens with live reload, using that running LogLens for data.
- `npm run build` in `web/` type-checks and rebuilds `web/dist`.
