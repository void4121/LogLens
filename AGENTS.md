# AGENTS.md: guide for people and AI tools changing this code

**What this is:** a case manager and log review tool for incident response. One Rust program serves the
web pages and the API on `127.0.0.1`. Details are in [ARCHITECTURE.md](./ARCHITECTURE.md).

**Stack:** Rust + Axum | JSON case files | one page of plain JavaScript in `static/index.html`, with no build step.

## Where do I put X?
| I want to... | Put it in |
|---|---|
| read a new file format | `src/parse.rs` |
| support a new product's export | a profile in `src/sources.rs`, with a link to what the vendor says about time zones |
| read a new way of writing times | `src/times.rs` |
| change how logs are searched or counted | `src/log_query.rs`, with the filter rules in `src/filters.rs` |
| add an API route | the module for that area, then list it in `src/main.rs` |
| change what a case stores | `src/model.rs`. Older case files must still open, so give new fields a default |
| change how cases are read or saved | `src/case_store.rs` and `src/sync.rs` |
| add or change a rule for findings | `rules/*.yml`, in the Sigma format. Add an event it finds to the tests in `src/rules.rs` |
| change the Detection rules page or its writing guide | `static/rules-page.js` |
| add a check that compares several events | `src/findings.rs` |
| change what an exclusion can match | `src/exclusions.rs` |
| map a product's columns for the rules | `src/seen.rs` |
| change how an attack is traced | `src/trace.rs` |
| change what the audit trail records | `src/audit.rs`. Changes to `case.json` are found by comparing, so add a new part of a case to `LISTS`. For anything else, call `audit::record`. How an entry is told and opened is in `static/audit.js` |
| change what can be undone | `src/undo.rs`. Each change in `src/audit.rs` carries an `Edit` with the values before and after. A change without one is listed as "Can't undo", with the reason from `never` |
| change "How it spread" on the Graph tab | `src/spread.rs` for which events count, `static/spread.js` for the order, the links and the wording |
| change the investigator notes | `static/notes.js`. The text box that they share with the Knowledge Base is `static/text-editor.js` |
| change the Findings tab | `static/findings.js` |
| change a screen | `static/index.html` |
| explain something on a screen | `help(text, about)` in `static/index.html`, which hides it behind a "?". Keep on the page only what someone needs every time |
| add a tool to the log guide, or change its steps | `static/log-guide.js`, with a link to the vendor's page |
| change when a log is suggested | `static/log-suggestions.js`, or `src/log_coverage.rs` for what is read from the logs. What a log can be searched for is in `static/log-guide.js` |
| change what counts as a possible duplicate, or how two entries merge | `static/duplicates.js` |
| change what AI import asks for, or how it reads an answer | `static/ai-import.js` |
| change what the guided tour says or highlights | `STEPS` in `static/tour.js`. Its sample case is in `static/tour-sample.js` |
| add something to a case from another tab | give it an `origin` with `newOrigin`, or call `markAdded` for a line on Overview. How it is shown and opened is in `static/origins.js` |
| change the Word report | `src/report.rs` |
| record a design decision | `docs/adr/NNNN-title.md` |

## Rules
1. Case files are the record.
2. The case folder can be local, on a network share, or synced by any service. Never require one of them, and never
   put a live database in it.
3. Write case files through `sync::write_atomic`, and check the revision first. Other people may be saving the same case.
4. Listen on `127.0.0.1` only until logins exist, and keep `src/guard.rs` in front of every route.
5. Keep the first build to a few minutes. Ask before adding a dependency that compiles a large C or C++ library.
6. Never treat a time without a zone as certain. Label it, and keep what the log said (docs/adr/0004).
7. API keys are never logged or returned by the API.
8. No real logs, names, companies or internal addresses in code, samples, tests, screenshots or commits.
   Use `example.com` and the documentation IP ranges.

## Commands
- `cargo test` runs the backend tests.
- `node --test tests/merge.test.js` tests how two people's edits are combined.
- `node --test tests/case-tools.test.js` tests the calculations the page uses, such as times, drafts and the map.
- `node --test tests/log-guide.test.js` tests what the log guide suggests.
- `node --test tests/log-suggestions.test.js` tests which logs are suggested next.
- `node --test tests/duplicates.test.js` tests which entries are flagged as possible duplicates.
- `node --test tests/ai-import.test.js` tests how AI answers are read, checked and added to a case.
- `node --test tests/findings.test.js` tests how findings are sorted and reviewed, and how the coverage of a file is explained.
- `node --test tests/spread.test.js` tests the order of accounts in "How it spread", what connects them, and how it is worded and laid out.
- `node --test tests/origins.test.js` tests where entries and lines came from, and what their marks open.
- `node --test tests/audit.test.js` tests how recorded changes are told, filtered and found again.
- `node --test tests/tour.test.js` tests that the tour covers every tab and points at parts of the page that exist.
- `cargo run` starts LogLens at http://127.0.0.1:8787. Set `LOGLENS_DATA` to a scratch folder first.
- `cargo build --profile local` builds a program to try, faster than a release build.
