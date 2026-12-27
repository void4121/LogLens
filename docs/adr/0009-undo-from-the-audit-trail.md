# 0009: Undo works on one entry of the audit trail, and never over later work

## Decision

An entry of the audit trail keeps the values before and after the change (`Edit` in `src/undo.rs`). Undo puts the old values back only if the case still has the new ones. An undo is saved like any other change and is an entry of its own, so redo is the same step the other way round.

## Why

- **One change at a time.** Going back to an earlier copy of the case would also throw away everything that was done since, including the work of a coworker.
- **Nothing is lost silently.** If a value was changed again, the popup says to undo the later change first. It doesn't merge or guess.
- **The server does it.** The page doesn't get the earlier values, and the server checks them against the case on disk under the same lock as a save.

## What follows

- Changes to logs can't be undone. Logs are not in `case.json`, and keeping a second copy of them could double the size of a case.
- Adding or removing an evidence file can't be undone here. Undoing an addition would delete a file, and a removed file is gone.
- Lookups, the category, and timeline times that followed from a log file's time zone or columns can't be undone here.
- Entries can come from someone else's case package. An undo may never change the case ID, the list of evidence files or a link to something that is not a case ID.
- A bulk change is undone as a whole or not at all.
- Removed text stays in the `history` folder, and goes along when the case is handed over.
- History files are closed at 512 KB as well as at 1,000 entries.
