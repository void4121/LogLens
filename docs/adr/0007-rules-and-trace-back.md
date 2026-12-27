# 0007: Rules in the Sigma format, and tracing by shared values

## Decision

Findings come from rules in the [Sigma](https://sigmahq.io) format, run by the `rsigma` crates inside LogLens, plus a few checks in Rust that compare several events. Trace back follows values that events share, such as an address, account, link or message ID, from one bad value to the earliest connected event.

LogLens comes with its own rules in `rules/`, written for the columns of the logs it imports. Analysts can add more, including those from SigmaHQ.

## Why

- **Sigma is what others write.** Analysts can use public rules and share their own.
- **Public rules alone would find little.** Most expect the column names of a log server, not of a file downloaded from an admin page. `src/seen.rs` maps both to the same names, and gives every log the common fields `LogLens.actor`, `.event`, `.ip`, `.detail` and `.signin`, so a rule can apply to a log that LogLens doesn't know.
- **Every result can be explained.** Fixed rules say why each event is listed and each step is connected. No AI is used, and nothing leaves the computer.
- **`rsigma` is pure Rust and small.** It adds about a minute to the first build. It is young, so its version is fixed to 0.31.

## What follows

- A finding is a reason to look, never a conclusion. Nothing enters the timeline or report without a click, and Trace back says "likely".
- Every file is listed with what could be checked in it. `confirmed` in `src/seen.rs` is false for exports that the vendor's public pages don't describe.
- An exclusion hides matches, never events, and is one list for all findings, because analysts think of a trusted source and not of a rule. It is compared with every column when the logs are checked, so changing one checks them again. The page shows how many exclusions there are and how many events each one matches.
- A file with an unknown time zone is only compared with itself (docs/adr/0004).
- Every rule can be read and turned off, also the checks in Rust, whose source is built into the program for that page. Only what is turned off is saved, so new rules start on.
- `informational` rules are not listed as findings. They are clues for Trace back. The tag `loglens.<step>` says which part of an attack a rule shows.
- Sigma correlation rules, and rules for logs that LogLens can't import, are listed as not in use, with the reason.
- SigmaHQ's rules are under the Detection Rule License, which asks that the author is shown. Findings show the author of each rule. None of those rules are copied into this repository.
- YARA is not included. It searches files, and logs hold only their names and hashes. It could later check files on the Evidence tab, but `yara-x` made the build about five minutes longer.
