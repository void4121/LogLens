# 0008: The audit trail compares saves, and each computer writes its own files

## Decision

When a case is saved, `src/audit.rs` compares it with `case.json` on disk and records what differs. Changes to logs, which are not in `case.json`, are recorded where they are made. Entries are kept in `<case>/history/`, in files that belong to one account on one computer.

Each entry has the time, the computer's signed-in account and its name.

## Why

- **Nothing is forgotten.** A comparison covers every button and every route, also ones added later by someone who doesn't know about the audit trail.
- **A shared folder stays safe.** One list for everyone would be a second file that several computers write. With a file each, a sync service never has to choose between two versions.
- **It is not in `case.json`.** There it would be sent with every save, would grow with the case, and would be dropped by an older version of LogLens.
- **The account is the most that can be known.** LogLens has no sign-in. The case owner, which notes use as their author, is a text field that says nothing about who made a change.

## What follows

- It is a record of the work, not proof. Anyone who can open the folder can edit it, and the page says so.
- Edits of the same text within 10 minutes are one entry, because typing saves twice a second. More than 20 alike changes in one save are one entry too.
- A file is closed after 1,000 entries or 512 KB, and a new one is started. Nothing is deleted.
- If an entry can't be written, the change itself is still saved.
- Saves by versions before 0.9.0 leave no entry.
- A case package carries the entries. After an import they are in `before-import.json`.
- A new part of a case is only recorded once it is in `LISTS`, or compared by a function of its own.
